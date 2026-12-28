"""0.1.2 · coreguard: la memoria del núcleo, el swap y el código que entra en el núcleo, en los programas del conjunto fijado.
Qué contesta cada uno, instrucción a instrucción; lo que el servidor ya usaba, qué va en los mapas y con qué ventana, y lo
que ve la persona.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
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

from arx import accounts  # noqa: E402
from arx.modules import bpflsm, coreguard, doctor, kguard, kshield, modguard, procguard  # noqa: E402
from arx.modules import rawdisk, selfprotect, setup  # noqa: E402

cg = coreguard
S, O, QUIET, TELL, TOOLS, BOXES = cg.SESSIONS, cg.OTHERS, cg.QUIET, cg.TELL, cg.TOOLS, cg.CONTAINERS
NOW, PID, UNSET = 10 ** 9, 900, 0xFFFFFFFF
CORE, COREOK, SWAPS, WHO, OCCUPIED, TRIES, PIDS = 3, 4, 5, 6, 7, 8, 9
MAPS = {"core": CORE, "coreok": COREOK, "swaps": SWAPS, "who": WHO, "occupied": OCCUPIED, "tries": TRIES,
        "corepid": PIDS}
# un núcleo inventado: dónde está cada campo, y sus números
REGS = {"nr": 0x78, "nr_size": 8, "load_nr": 246, "load_flags": 0x38, "load_segs": 0x60, "file_nr": 320, "file_flags": 0x48}
OFF = {"tgid": 0x10, "group_leader": 0x18, "start": 0x28, "loginuid": 0x30, "mm": 0x38, "exe_file": 0x40, "f_inode": 0x20,
       "f_mode": 0x08, "i_sb": 0x28, "i_ino": 0x48, "i_generation": 0x50, "s_dev": 0x10, "i_flags": 0x0C, "i_mode": 0x00,
       "i_rdev": 0x4C + 0x10, "kexec_regs": REGS,
       "reasons": {"LOCKDOWN_KCORE": 20, "LOCKDOWN_DEV_MEM": 2, "LOCKDOWN_MODULE_SIGNATURE": 1, "LOCKDOWN_HIBERNATION": 5,
                   "LOCKDOWN_BPF_READ_KERNEL": 23, "LOCKDOWN_BPF_WRITE_USER": 16, "LOCKDOWN_KPROBES": 22},
       "real_parent": 0x50, "task_fs": 0x58, "thread_pid": 0x60, "cgroups": 0x68, "fs_root": 0x18, "path_dentry": 0x08,
       "pid_level": 0x04, "pid_numbers": 0x60, "upid_ns": 0x08, "child_reaper": 0x40, "dfl_cgrp": 0x88, "cg_level": 0xEC,
       "kn": 0x100, "cg_self": 0x10, "css_parent": 0xD0, "kn_name": 0x70, "sessionid": 0x34, "f_path": 0x40, "d_name": 0x20,
       "qstr_name": 0x08, "s_magic": 0x60, "event_attr": 0xD0, "attr_type": 0x04, "swap_calls": (224, 225)}
MM, EXE, EXE_INODE, EXE_SB, FILE, INODE, PT = (0x100000 * i for i in range(2, 9))
KEY = bpflsm.file_key(0x800002, 77, 5)
WAYS = {cg.KCORE: 20, cg.DEVMEM: 2, cg.MODULE: 1, cg.HIBERNATE: 5, cg.BPFREAD: 23, cg.BPFWRITE: 16, cg.PROBE: 22}


def u32(*n):
    return struct.pack(f"<{len(n)}I", *(x & 0xFFFFFFFF for x in n))


def u64(*n):
    return struct.pack(f"<{len(n)}Q", *(x & 0xFFFFFFFFFFFFFFFF for x in n))


class Programs(unittest.TestCase):
    def ask(self, *args, flags=None, session=False, until=0, role=None, vacant=False, exe=0, pid=PID, off=None,
            maps=MAPS, call=None, swaps=(), file=None, start=70, more=(), unreadable=(), mine=0, whose=(1000, 5), datum=0,
            vouched=False, pids=()):
        """(lo que devuelve, {marca: destino} de lo apuntado). `flags`: {código: qué se hace}; `exe`: los códigos que se
        le dejan al ejecutable de quien lo pide; `call`: (número, banderas, segmentos) de su llamada; `file`: (modo, tipo,
        banderas, dispositivo) del fichero que abre; `more`: [(dirección, bytes)] de más en su memoria; `until`: la ventana de
        todo; `mine` y `whose`: la de módulos y de quién es (la sesión que pregunta es la 5 de 1000); `vouched`: su ejecutable es de
        un paquete comprobado; `pids`: [(proceso, clase, comienzo)] de `corepid`."""
        off = OFF if off is None else off
        who = {} if role is None else {bpflsm.who_key(pid, role, 70): u32(1)}
        self.vm = vm = VM({
            CORE: HashMap(4, cg.RULE.size, {u32(c): cg.RULE.pack(f, datum, until, mine, whose[0] | whose[1] << 32)
                                                  for c, f in (flags or {}).items()}),
            COREOK: HashMap(16, 4, {KEY: u32(sum(1 << c for c in exe or ()) | (cg.VOUCHED if vouched else 0))}
                            if exe or vouched else {}),
            SWAPS: HashMap(4, 4, {u32(d): u32(swaps[d] if isinstance(swaps, dict) else cg.SWAP) for d in swaps}),
            WHO: HashMap(16, 4, who),
            OCCUPIED: HashMap(4, 4, {} if vacant else {bytes(4): u32(6)}), TRIES: HashMap(4, 48),
            PIDS: HashMap(16, 4, {cg.PROC.pack(*p): u32(1) for p in pids})}, pid=pid, now=NOW)
        put = vm.put
        put(CTX, u64(*(x | 0xABCD << 32 if x < 0x1000 else x for x in args)))       # la mitad alta no se mira
        for at, data in ((TASK + OFF["group_leader"], u64(TASK)), (TASK + OFF["start"], u64(start * bpflsm.NSEC_PER_TICK)),
                         (TASK + OFF["loginuid"], u32(1000 if session else UNSET)), (TASK + OFF["mm"], u64(MM)),
                         (TASK + OFF["sessionid"], u32(5 if session else UNSET)), (TASK + OFF["tgid"], u32(pid)),
                         (MM + OFF["exe_file"], u64(EXE)), (EXE + OFF["f_inode"], u64(EXE_INODE)),
                         (EXE_INODE + OFF["i_ino"], u64(77)), (EXE_INODE + OFF["i_generation"], u32(5)),
                         (EXE_INODE + OFF["i_sb"], u64(EXE_SB)), (EXE_SB + OFF["s_dev"], u32(0x800002))):
            put(at, data)
        if call is not None:
            nr, cflags, segs = call
            vm.regs = PT
            put(PT + REGS["nr"], u64(nr))
            put(PT + REGS["load_flags"], u64(cflags if nr & 0xFFFFFFFF == REGS["load_nr"] else 0))
            put(PT + REGS["file_flags"], u64(cflags if nr & 0xFFFFFFFF == REGS["file_nr"] else 0))
            put(PT + REGS["load_segs"], u64(segs))
        if file is not None:
            mode, kind, iflags, dev = file
            put(FILE + OFF["f_mode"], u32(mode))
            put(FILE + OFF["f_inode"], u64(INODE))
            put(INODE + OFF["i_flags"], u32(iflags))
            put(INODE + OFF["i_mode"], struct.pack("<H", kind | 0o660))
            put(INODE + OFF["i_rdev"], u32(dev))
            put(INODE + OFF["i_sb"], u64(EXE_SB))
        for at, data in more:
            put(at, data)
        vm.unreadable = set(unreadable)
        got = vm.run(self.program(off, maps))
        tried = {}
        for k, v in vm.items(TRIES).items():
            _n, sig, target = struct.unpack_from("<QQQ", v)
            self.assertEqual(k, bpflsm.try_key(pid, sig))
            tried[sig], self.full = target & (0xFF | cg.WIDE), target
            self.assertEqual(bool(target & cg.IN_SESSION), session and off.get("loginuid") is not None, "y si fue una sesión")
        return got, tried


class TheReasons(Programs):
    program = staticmethod(cg.reason_program)
    DENIED = -bpflsm.EPERM

    def test_each_one_has_its_rule(self):
        for code, reason in WAYS.items():
            told = {cg.CORE_MARK: code}
            for flags, session, want in ((S | O, True, (self.DENIED, told)), (S | O, False, (self.DENIED, told)),
                                         (S, True, (self.DENIED, told)), (S, False, (0, {})),
                                         (O, True, (0, {})), (O, False, (self.DENIED, told)),
                                         (S | O | QUIET, True, (self.DENIED, {})), (S | O | QUIET, False, (self.DENIED, {})),
                                         (S | TELL, False, (0, {cg.CORE_MARK: code | cg.WIDE})),
                                         (S | TELL, True, (self.DENIED, told)), (0, True, (0, {}))):
                self.assertEqual(self.ask(reason, flags={code: flags}, session=session), want, (code, flags, session))

    def test_the_other_reasons_go_on(self):
        for reason in (0, 3, 4, 6, 19, 21, 30):
            self.assertEqual(self.ask(reason, flags={c: S | O for c in cg.NAMES}, session=True), (0, {}))
            self.assertEqual(self.vm.calls, [])
        self.assertEqual(self.ask(20, flags={cg.SWAP: S | O}, session=True), (0, {}), "sin regla, pasa")

    def test_with_a_window(self):
        for session in (True, False):
            self.assertEqual(self.ask(20, flags={cg.KCORE: S | O}, session=session, until=NOW + 1), (0, {}))
            for until in (NOW, NOW - 1):
                self.assertEqual(self.ask(20, flags={cg.KCORE: S | O}, session=session, until=until)[0], self.DENIED)

    def test_the_window_of_a_session(self):
        rule, mine = {cg.KCORE: S | O}, NOW + 1
        none = (cg.NOBODY, 0)
        for whose, session, want in (((1000, 5), True, 0), ((1000, 6), True, -1), ((1001, 5), True, -1), ((0, 5), True, -1),
                                     (none, True, -1), ((1000, 5), False, 0), (none, False, 0)):
            self.assertEqual(self.ask(20, flags=rule, session=session, mine=mine, whose=whose)[0], want, (whose, session))
            self.assertEqual(self.ask(20, flags=rule, session=session, mine=NOW, whose=whose)[0], -1, "se acabó")
            self.assertEqual(self.ask(20, flags=rule, session=session, mine=mine, until=mine, whose=whose)[0], 0, "la de todo")
        for gone in ("loginuid", "sessionid"):
            self.assertEqual(self.ask(20, flags=rule, session=True, mine=mine, whose=(1001, 6), off={**OFF, gone: None})[0], 0)

    def test_arx_and_a_vacant_set(self):
        rule = {cg.KCORE: S | O}
        for role in (bpflsm.ROLE_GATE, bpflsm.ROLE_GUARD):
            self.assertEqual(self.ask(20, flags=rule, session=True, role=role), (0, {}))
            self.assertEqual(self.ask(20, flags=rule, role=role, start=71)[0], self.DENIED, "el mismo número, otro proceso")
        self.assertEqual(self.ask(20, flags=rule, role=bpflsm.ROLE_CHILD)[0], self.DENIED)
        self.assertEqual(self.ask(20, flags=rule, session=True, vacant=True), (0, {}))

    def test_the_listed_executables(self):
        for flags, session, exe, want in ((S | O, False, (cg.KCORE,), 0), (S | O, True, (cg.KCORE,), self.DENIED),
                                          (S | O | TOOLS, True, (cg.KCORE,), 0), (S | O | TOOLS, True, (cg.SWAP,), self.DENIED),
                                          (S | O | TOOLS, True, (), self.DENIED), (S | O, False, (cg.SWAP, cg.DEVMEM), self.DENIED)):
            self.assertEqual(self.ask(20, flags={cg.KCORE: flags}, session=session, exe=exe)[0], want, (flags, session, exe))

    def test_pid_1_is_like_the_rest_here(self):
        for code, reason in WAYS.items():
            self.assertEqual(self.ask(reason, flags={code: S | O}, pid=1)[0], self.DENIED, code)

    def test_a_kernel_without_those_fields(self):
        for gone in ("loginuid", "mm", "exe_file"):
            off = {**OFF, gone: None}
            self.assertEqual(self.ask(20, flags={cg.KCORE: S | O}, session=True, off=off)[0], self.DENIED, gone)
            self.assertEqual(self.ask(20, flags={cg.KCORE: S | O | TOOLS}, off=off, exe=(cg.KCORE,))[0],
                             0 if gone == "loginuid" else self.DENIED)
        self.assertEqual(self.ask(20, flags={cg.KCORE: S | TELL}, session=True, off={**OFF, "loginuid": None}),
                         (0, {cg.CORE_MARK: cg.KCORE | cg.WIDE}))

    def test_a_set_from_before(self):
        for gone in cg.MAPS:
            maps = {k: v for k, v in MAPS.items() if k != gone}
            for program in (cg.reason_program, cg.read_program, cg.load_program, cg.swap_program):
                self.assertEqual(VM({}).run(program(OFF, maps)), 0, (gone, program))


class AnotherKernel(Programs):
    """kernel_read_file(file, id, contents) y kernel_load_data(id, contents)."""
    BOTH = {cg.KEXEC: S | O, cg.CRASH: S | TELL}

    def read(self, kind, **k):
        self.program = cg.read_program
        return self.ask(FILE, kind, 1, flags=self.BOTH, **k)

    def load(self, kind, **k):
        self.program = cg.load_program
        return self.ask(kind, 0, flags=self.BOTH, **k)

    def test_with_its_file(self):
        for kind in (modguard.READING_KEXEC_IMAGE, modguard.READING_KEXEC_INITRAMFS):
            for session in (True, False):
                self.assertEqual(self.read(kind, session=session, call=(320, 0, 0)), (-1, {cg.CORE_MARK: cg.KEXEC}))
            self.assertEqual(self.read(kind, session=True, call=(320, modguard.KEXEC_FILE_ON_CRASH, 0)),
                             (-1, {cg.CORE_MARK: cg.CRASH}))
            self.assertEqual(self.read(kind, call=(320, modguard.KEXEC_FILE_ON_CRASH, 0)),
                             (0, {cg.CORE_MARK: cg.CRASH | cg.WIDE}))
            self.assertEqual(self.read(kind, until=NOW + 1, session=True, call=(320, 0, 0)), (0, {}))
        for kind in (0, 1, modguard.READING_MODULE, 5, 6, modguard.READING_MODULE_COMPRESSED):
            self.assertEqual(self.read(kind, session=True, call=(320, 0, 0)), (0, {}), kind)

    def test_from_memory(self):
        kind = modguard.READING_KEXEC_IMAGE
        self.assertEqual(self.load(kind, call=(246, 0, 3)), (-1, {cg.CORE_MARK: cg.KEXEC}))
        self.assertEqual(self.load(kind, call=(246, modguard.KEXEC_ON_CRASH, 3)), (0, {cg.CORE_MARK: cg.CRASH | cg.WIDE}))
        self.assertEqual(self.load(kind, session=True, call=(246, modguard.KEXEC_ON_CRASH, 3)), (-1, {cg.CORE_MARK: cg.CRASH}))
        for flags in (0, modguard.KEXEC_ON_CRASH):
            self.assertEqual(self.load(kind, session=True, call=(246, flags, 0)), (0, {}), "quitar el que había")
        self.assertEqual(self.load(modguard.READING_MODULE, session=True, call=(246, 0, 3)), (0, {}))

    def test_without_its_registers(self):
        kind = modguard.READING_KEXEC_IMAGE
        self.assertEqual(self.load(kind, call=None), (-1, {cg.CORE_MARK: cg.KEXEC}))                 # un hilo del núcleo
        self.assertEqual(self.load(kind, call=(1, 0, 0)), (-1, {cg.CORE_MARK: cg.KEXEC}), "otra llamada")
        off = {**OFF, "kexec_regs": None}
        self.assertEqual(self.load(kind, off=off), (0, {cg.CORE_MARK: cg.CRASH | cg.WIDE}))
        self.assertEqual(self.load(kind, off=off, session=True), (-1, {cg.CORE_MARK: cg.CRASH}))

    def test_where_the_number_takes_four_bytes(self):
        off = {**OFF, "kexec_regs": {**REGS, "nr_size": 4}}
        self.assertEqual(self.load(modguard.READING_KEXEC_IMAGE, off=off, call=(246 | 7 << 32, modguard.KEXEC_ON_CRASH, 3)),
                         (0, {cg.CORE_MARK: cg.CRASH | cg.WIDE}))


class TheSwap(Programs):
    program = staticmethod(cg.swap_program)
    RULE = {cg.SWAP: S | O | TOOLS}
    REG, BLK, CHR = 0o100000, 0o060000, 0o020000

    def test_a_file_in_use_and_a_device(self):
        for session in (True, False):
            for file in ((1, self.REG, cg.S_SWAPFILE, 0), (3, self.REG, cg.S_SWAPFILE | 1, 0), (1, self.BLK, 0, 0x800003)):
                self.assertEqual(self.ask(FILE, flags=self.RULE, session=session, swaps=(0x800003,), file=file),
                                 (-1, {cg.CORE_MARK: cg.SWAP}), file)

    def test_what_is_not_the_swap(self):
        for file in ((2, self.REG, cg.S_SWAPFILE, 0), (2, self.BLK, 0, 0x800003), (1, self.REG, 0, 0x800003),
                     (1, self.CHR, 0, 0x800003), (1, self.BLK, 0, 0x800004), (1, self.REG, 0x2FF & ~cg.S_SWAPFILE, 0)):
            self.assertEqual(self.ask(FILE, flags=self.RULE, session=True, swaps=(0x800003,), file=file), (0, {}), file)

    def test_the_tools_of_the_system_and_pid_1(self):
        file = (1, self.BLK, 0, 0x800003)
        for session in (True, False):
            self.assertEqual(self.ask(FILE, flags=self.RULE, session=session, swaps=(0x800003,), file=file, exe=(cg.SWAP,)),
                             (0, {}))
        self.assertEqual(self.ask(FILE, flags=self.RULE, swaps=(0x800003,), file=file, until=NOW + 1), (0, {}))
        for calls in cg.SWAP_CALLS.values():
            for nr, want in ((calls[0], 0), (calls[1], 0), (calls[0] - 1, -1), (257, -1), (437, -1)):
                for size in (8, 4):
                    got = self.ask(FILE, flags=self.RULE, swaps=(0x800003,), file=file, pid=1, call=(nr, 0, 0),
                                   off={**OFF, "swap_calls": calls, "kexec_regs": {**REGS, "nr_size": size}})
                    self.assertEqual(got[0], want, (nr, size))
                    self.assertEqual(got[1], {} if want == 0 else {cg.CORE_MARK: cg.SWAP})
            # la llamada solo cuenta en el PID 1
            self.assertEqual(self.ask(FILE, flags=self.RULE, swaps=(0x800003,), file=file, call=(calls[1], 0, 0),
                                      off={**OFF, "swap_calls": calls})[0], -1)
        self.assertEqual(self.ask(FILE, flags=self.RULE, swaps=(0x800003,), file=file, pid=1)[0], -1)     # sin registros

    def test_pid_1_only_opens_the_swap(self):
        """Lo demás de coreguard que no es de sus unidades, como de cualquiera."""
        for program, args, codes in ((cg.reason_program, (WAYS[cg.KCORE],), (cg.KCORE,)),
                                     (cg.reason_program, (WAYS[cg.DEVMEM],), (cg.DEVMEM,)),
                                     (cg.load_program, (modguard.READING_KEXEC_IMAGE,), (cg.KEXEC, cg.CRASH)),
                                     (cg.read_program, (0, modguard.READING_KEXEC_IMAGE), (cg.KEXEC, cg.CRASH))):
            self.program = program
            for call in ((REGS["load_nr"], 0, 1), (REGS["load_nr"], 1, 1), (cg.SWAP_CALLS["aarch64"][1], 0, 0)):
                got, tried = self.ask(*args, flags=dict.fromkeys(codes, S | O), pid=1, call=call)
                self.assertEqual((got, tried[cg.CORE_MARK] in codes), (-1, True), (program, call))

    def test_pid_1_where_its_call_cannot_be_read(self):
        file = (1, self.BLK, 0, 0x800003)
        for lost in ("kexec_regs", "swap_calls"):
            self.assertEqual(self.ask(FILE, flags=self.RULE, swaps=(0x800003,), file=file, pid=1, off={**OFF, lost: None}),
                             (0, {}))

    def test_the_numbers_of_swapon_and_swapoff(self):
        self.assertEqual(cg.SWAP_CALLS, {"x86_64": (167, 168), "aarch64": (224, 225)})
        self.assertEqual(set(cg.SWAP_CALLS), set(modguard.KEXEC_CALLS))


class WhereItRuns(Programs):
    """Quien lo pide: su cgroup, quién lo lanzó, su espacio de procesos y su raíz."""
    ATTR, PARENT, THREAD, NS, INIT, FS, INIT_FS, SET, UNIT_CG, SLICE_CG, UNIT_KN, SLICE_KN, UNIT_NAME, SLICE_NAME = (
        0x2000000 + 0x1000 * i for i in range(14))
    ROOT, ELSEWHERE = 0xFFFF888000111000, 0xFFFF888000222000

    def around(self, unit=b"falco.service", top=b"system.slice", level=2, parent=1, ns=0, root=ROOT):
        """`unit`, `top`, `level`: su cgroup; `parent`: quién lo lanzó; `ns`: cuántos espacios de procesos tiene encima;
        `root`: su directorio raíz."""
        f = OFF
        pointers = [(TASK + f["real_parent"], self.PARENT), (TASK + f["thread_pid"], self.THREAD), (TASK + f["task_fs"], self.FS),
                    (TASK + f["cgroups"], self.SET), (self.THREAD + f["pid_numbers"] + f["upid_ns"], self.NS),
                    (self.NS + f["child_reaper"], self.INIT), (self.INIT + f["task_fs"], self.INIT_FS),
                    (self.INIT_FS + f["fs_root"] + f["path_dentry"], self.ROOT), (self.FS + f["fs_root"] + f["path_dentry"], root),
                    (self.SET + f["dfl_cgrp"], self.UNIT_CG), (self.UNIT_CG + f["kn"], self.UNIT_KN),
                    (self.UNIT_CG + f["cg_self"] + f["css_parent"], self.SLICE_CG + f["cg_self"]),
                    (self.SLICE_CG + f["kn"], self.SLICE_KN), (self.UNIT_KN + f["kn_name"], self.UNIT_NAME),
                    (self.SLICE_KN + f["kn_name"], self.SLICE_NAME)]
        return [(self.PARENT + f["tgid"], u32(parent)), (self.THREAD + f["pid_level"], u32(ns)),
                (self.UNIT_CG + f["cg_level"], u32(level)), (self.UNIT_NAME, unit + b"\0basura"),
                (self.SLICE_NAME, top + b"\0basura"), *((at, u64(to)) for at, to in pointers)]


class ABpfProgram(WhereItRuns):
    """Cargar un programa de una clase que sigue punteros del núcleo: quién es, y qué se hace."""
    program = staticmethod(cg.trace_program)
    DENIED, PASS = (-1, {cg.CORE_MARK: cg.TRACE}), (0, {})
    TOLD = (0, {cg.CORE_MARK: cg.TRACE | cg.WIDE})

    def load(self, kind=26, cmd=5, gone=(), flags=S | O, **k):
        """`gone`: los campos que no se pueden leer; lo demás, de around() o de ask()."""
        where = {n: k.pop(n) for n in ("unit", "top", "level", "parent", "ns", "root") if n in k}
        return self.ask(cmd, self.ATTR, flags={cg.TRACE: flags}, more=[(self.ATTR, u32(kind)), *self.around(**where)],
                        unreadable=gone, **k)

    def test_which_ones(self):
        for kind in range(1, 34):
            want = self.DENIED if kind in modguard.KMEM_TYPES else self.PASS
            for session in (True, False):
                self.assertEqual(self.load(kind, session=session), want, kind)
        for cmd in (0, 1, 4, 6, 7, 17, 28, 36):
            self.assertEqual(self.load(cmd=cmd, session=True), self.PASS, cmd)
        self.assertEqual(self.ask(5, 0, flags={cg.TRACE: S | O}, session=True), self.PASS, "sin la petición")

    def test_who_is_asked(self):
        for flags, session, want in ((S, True, self.DENIED), (S, False, self.PASS), (O, True, self.PASS), (O, False, self.DENIED),
                                     (0, True, self.PASS), (S | O | BOXES, True, self.DENIED),
                                     (S | O | BOXES, False, self.DENIED)):
            self.assertEqual(self.load(flags=flags, session=session), want, (flags, session))
        for k in ({"until": NOW + 1}, {"vacant": True}, {"role": bpflsm.ROLE_GATE}, {"role": bpflsm.ROLE_GUARD}, {"pid": 1}):
            self.assertEqual(self.load(**k), self.PASS, k)
        self.assertEqual(self.load(role=bpflsm.ROLE_RELAY), self.DENIED)

    def test_the_listed_executables(self):
        self.assertEqual(self.load(exe=(cg.TRACE,)), self.PASS)
        self.assertEqual(self.load(exe=(cg.TRACE,), session=True), self.DENIED)
        self.assertEqual(self.load(exe=(cg.SWAP, cg.KCORE)), self.DENIED)

    def test_arx_as_it_starts(self):
        for unit in (b"arx-gate.service", b"arx.service"):
            self.assertEqual(self.load(unit=unit, top=b"arx.slice"), self.PASS, unit)
            self.assertEqual(self.load(unit=unit, top=b"arx.slice", session=True), self.DENIED, unit)
        for k in ({"unit": b"arx-gate.servicex"}, {"unit": b"arx-gate.service.d"}, {"unit": b"arx.servic"}, {"unit": b"arx"},
                  {"unit": b""}, {"unit": b"xarx.service"}, {"unit": b"mysql-db.service"}, {"unit": b"arx-gate.service-otra-mas-larga"},
                  {"top": b"system.slice"}, {"top": b"arx.slice2"}, {"top": b"arx.slic"}, {"level": 1}, {"level": 3},
                  {"parent": 2}, {"parent": PID}, {"parent": 0}):
            self.assertEqual(self.load(**{"unit": b"arx-gate.service", "top": b"arx.slice", **k}), self.DENIED, k)

    def test_a_field_that_cannot_be_read(self):
        """Lo que no se puede leer no reconoce a nadie: ni a Arx ni a un contenedor."""
        f, arx = OFF, {"unit": b"arx.service", "top": b"arx.slice"}
        for at in (TASK + f["real_parent"], self.PARENT + f["tgid"], TASK + f["cgroups"], self.SET + f["dfl_cgrp"],
                   self.UNIT_CG + f["cg_level"], self.UNIT_CG + f["kn"], self.UNIT_KN + f["kn_name"], self.UNIT_NAME,
                   self.UNIT_CG + f["cg_self"] + f["css_parent"], self.SLICE_CG + f["kn"], self.SLICE_KN + f["kn_name"],
                   self.SLICE_NAME):
            self.assertEqual(self.load(gone=(at,), **arx), self.DENIED, hex(at))
        for at in (TASK + f["thread_pid"], self.THREAD + f["pid_level"], self.THREAD + f["pid_numbers"] + f["upid_ns"],
                   self.NS + f["child_reaper"], self.INIT + f["task_fs"], self.INIT_FS + f["fs_root"] + f["path_dentry"],
                   TASK + f["task_fs"], self.FS + f["fs_root"] + f["path_dentry"]):
            self.assertEqual(self.load(gone=(at,), root=self.ELSEWHERE, flags=S | O | BOXES), self.DENIED, hex(at))

    def test_a_container(self):
        for where in ({"ns": 1}, {"ns": 2}, {"root": self.ELSEWHERE}, {"ns": 1, "root": self.ELSEWHERE}):
            for flags, want in ((S | O | BOXES, self.TOLD), (S | O, self.DENIED), (S, self.PASS)):
                self.assertEqual(self.load(flags=flags, **where), want, (where, flags))
            self.assertEqual(self.load(flags=S | O | BOXES, session=True, **where), self.DENIED, where)

    def test_a_set_from_before(self):
        self.assertEqual(self.load(session=True, maps={**MAPS, "core": None}), self.PASS)


class ACheckedOne(WhereItRuns):
    """Los ejecutables de un paquete comprobado en la primera semana, y los procesos que apunta el gate."""
    program = staticmethod(cg.reason_program)
    RULE = S | O | cg.VOUCH
    DENIED, TOLD = (-1, {cg.CORE_MARK: cg.KCORE}), (0, {cg.CORE_MARK: cg.KCORE | cg.WIDE})
    SHELL, APT = 0x5000000, 0x5100000

    def reads(self, flags=RULE, gone=(), **k):
        where = {n: k.pop(n) for n in ("ns", "root", "unit", "top", "parent") if n in k}
        more = [*self.around(**where), *k.pop("more", ())]
        return self.ask(20, flags={cg.KCORE: flags}, more=more, unreadable=gone, **k)

    def family(self, *line):
        """La memoria de quienes están por encima: [(proceso, comienzo)], del padre hacia arriba."""
        out, below = [], TASK
        for i, (pid, start) in enumerate(line):
            at = self.SHELL + i * 0x1000
            out += [(below + OFF["real_parent"], u64(at)), (at + OFF["tgid"], u32(pid)), (at + OFF["group_leader"], u64(at)),
                    (at + OFF["start"], u64(start * bpflsm.NSEC_PER_TICK))]
            below = at
        return out

    def test_a_service_of_a_package(self):
        self.assertEqual(self.reads(vouched=True), self.TOLD)
        self.assertFalse(self.full & cg.IN_TX)
        self.assertEqual(self.reads(), self.DENIED, "su ejecutable no se ha comprobado")
        self.assertEqual(self.reads(vouched=True, session=True), self.DENIED)
        self.assertEqual(self.reads(vouched=True, ns=1), self.DENIED)
        self.assertEqual(self.reads(vouched=True, root=self.ELSEWHERE), self.DENIED)
        self.assertEqual(self.reads(vouched=True, flags=S | O), self.DENIED, "acabó la semana")

    def test_the_script_of_a_service(self):
        mine = (PID, cg.SCRIPT, 70)
        self.assertEqual(self.reads(pids=[mine]), self.TOLD)
        self.assertEqual(self.reads(pids=[(PID + 1, cg.SCRIPT, 70)]), self.DENIED, "otro proceso del mismo intérprete")
        self.assertEqual(self.reads(pids=[(PID, cg.SCRIPT, 71)]), self.DENIED, "el número es ya de otro proceso")
        self.assertEqual(self.reads(pids=[mine], session=True), self.DENIED)
        self.assertEqual(self.reads(pids=[mine], ns=1), self.DENIED)
        self.assertEqual(self.reads(pids=[mine], flags=S | O), self.DENIED)
        self.assertEqual(self.reads(pids=[(900, cg.SCRIPT, 50)], more=self.family((900, 50))), self.DENIED, "no sube a los padres")

    def test_what_a_package_manager_runs(self):
        dpkg = (900, cg.MANAGER, 50)
        for session in (False, True):
            for line in (((900, 50),), ((901, 60), (902, 55), (900, 50), (1, 0))):
                for flags in (S | O, self.RULE):
                    self.assertEqual(self.reads(pids=[dpkg], more=self.family(*line), flags=flags, session=session), self.TOLD)
                    self.assertTrue(self.full & cg.IN_TX)
            self.assertEqual(self.reads(pids=[dpkg], more=self.family((901, 60), (1, 0)), session=session), self.DENIED,
                             "otro proceso a la vez")
            self.assertEqual(self.reads(pids=[dpkg], more=self.family((900, 51)), session=session), self.DENIED,
                             "el número es ya de otro proceso")
        self.assertEqual(self.reads(pids=[(PID, cg.MANAGER, 70)]), self.TOLD, "él mismo")
        above = lambda n: [*((1000 + i, 60) for i in range(n - 1)), (900, 50)]  # noqa: E731
        self.assertEqual(self.reads(pids=[dpkg], more=self.family(*above(cg.CLIMB))), self.TOLD)
        self.assertEqual(self.reads(pids=[dpkg], more=self.family(*above(cg.CLIMB + 1))), self.DENIED)
        self.assertEqual(self.reads(pids=[dpkg], more=self.family((901, 60), (900, 50)),
                                   gone=(self.SHELL + OFF["real_parent"],)), self.DENIED)

    def test_a_disk_with_a_window(self):
        """Con una ventana se abre y queda apuntado quién fue; lo demás pasa sin más."""
        self.program = cg.swap_program
        disk, k = (3, 0o060000, 0, 0x800001), {"swaps": {0x800001: cg.DISK}, "more": self.around()}
        for flags, how in ((S | O, {"until": NOW + 1}), (S | O, {"mine": NOW + 1, "session": True})):
            self.assertEqual(self.ask(FILE, flags={cg.DISK: flags}, file=disk, **how, **k),
                             (0, {cg.CORE_MARK: cg.DISK | cg.WIDE}))
            self.assertEqual(self.ask(FILE, flags={cg.DISK: flags}, file=disk, **{**how, "until": 0, "mine": 0}, **k),
                             (-1, {cg.CORE_MARK: cg.DISK}))
        self.assertEqual(self.ask(FILE, flags={cg.SWAP: S | O}, file=(3, 0o060000, 0, 0x800001), until=NOW + 1,
                                  swaps=(0x800001,), more=self.around()), (0, {}))


class AProbe(WhereItRuns):
    """Poner una sonda: una kprobe (locked_down), un fichero de tracefs que se abre para escribir (file_open) o la PMU de
    uprobes (perf_event_alloc)."""
    DENIED, PASS, TOLD = (-1, {cg.CORE_MARK: cg.PROBE}), (0, {}), (0, {cg.CORE_MARK: cg.PROBE | cg.WIDE})
    EVENT, SB, DENTRY, NAME, PMU = 0x3000000, 0x3001000, 0x3002000, 0x3003000, 9
    RULES = {cg.PROBE: S | O, cg.SWAP: S | O | TOOLS}
    WAYS = ("kprobe", "file", "pmu")

    def a_file(self, name=b"uprobe_events", magic=cg.TRACEFS_MAGIC):
        return [(INODE + OFF["i_sb"], u64(self.SB)), (self.SB + OFF["s_magic"], u64(magic)),
                (FILE + OFF["f_path"] + OFF["path_dentry"], u64(self.DENTRY)),
                (self.DENTRY + OFF["d_name"] + OFF["qstr_name"], u64(self.NAME)), (self.NAME, name + b"\0basura")]

    def an_event(self, pmu):
        return [(self.EVENT + OFF["event_attr"] + OFF["attr_type"], u32(pmu))]

    def put_probe(self, way, where=None, name=b"uprobe_events", magic=cg.TRACEFS_MAGIC, mode=2, pmu=PMU, flags=None, **k):
        around, rules = self.around(**(where or {})), self.RULES if flags is None else {cg.PROBE: flags}
        if way == "kprobe":
            self.program = cg.reason_program
            return self.ask(22, flags=rules, more=around, **k)
        if way == "file":
            self.program = cg.swap_program
            return self.ask(FILE, flags=rules, more=self.a_file(name, magic) + around, file=(mode, 0o100000, 0, 0), **k)
        self.program = cg.probe_program
        return self.ask(self.EVENT, 0, flags=rules, datum=self.PMU, more=self.an_event(pmu) + around, **k)

    def test_who_is_asked(self):
        for way in self.WAYS:
            for flags, session, want in ((S, True, self.DENIED), (S, False, self.PASS), (O, True, self.PASS),
                                         (O, False, self.DENIED), (0, True, self.PASS), (S | O | BOXES, False, self.DENIED)):
                self.assertEqual(self.put_probe(way, flags=flags, session=session), want, (way, flags, session))
            for k in ({"until": NOW + 1}, {"mine": NOW + 1}, {"mine": NOW + 1, "session": True}, {"vacant": True},
                      {"role": bpflsm.ROLE_GATE}, {"role": bpflsm.ROLE_GUARD}, {"exe": (cg.PROBE,)}):
                self.assertEqual(self.put_probe(way, **k), self.PASS, (way, k))
            for k in ({"pid": 1}, {"exe": (cg.TRACE, cg.SWAP)}, {"exe": (cg.PROBE,), "session": True},
                      {"mine": NOW + 1, "session": True, "whose": (1000, 6)}):
                self.assertEqual(self.put_probe(way, **k), self.DENIED, (way, k))

    def test_arx_as_it_starts_and_a_container(self):
        arx = {"unit": b"arx.service", "top": b"arx.slice"}
        for way in self.WAYS:
            self.assertEqual(self.put_probe(way, arx), self.PASS, way)
            self.assertEqual(self.put_probe(way, {**arx, "parent": 2}), self.DENIED, way)
            for where in ({"ns": 1}, {"root": self.ELSEWHERE}):
                self.assertEqual(self.put_probe(way, where, flags=S | O | BOXES), self.TOLD, way)
                self.assertEqual(self.put_probe(way, where, flags=S | O), self.DENIED, way)

    def test_only_a_probe_looks_at_where_it_runs(self):
        for where in ({"unit": b"arx.service", "top": b"arx.slice"}, {"ns": 1}):
            self.program = cg.reason_program
            self.assertEqual(self.ask(20, flags={cg.KCORE: S | O}, more=self.around(**where)),
                             (-1, {cg.CORE_MARK: cg.KCORE}))
            self.assertEqual(bool(self.full & cg.IN_BOX), "ns" in where)
            self.program = cg.swap_program
            self.assertEqual(self.ask(FILE, flags={cg.SWAP: S | O}, more=self.around(**where),
                                      file=(1, 0o100000, cg.S_SWAPFILE, 0)), (-1, {cg.CORE_MARK: cg.SWAP}))

    def test_which_files(self):
        for name, magic, mode, want in ((b"uprobe_events", cg.TRACEFS_MAGIC, 2, self.DENIED),
                                        (b"dynamic_events", cg.TRACEFS_MAGIC, 3, self.DENIED),
                                        (b"uprobe_events", cg.TRACEFS_MAGIC, 1, self.PASS),
                                        (b"uprobe_events", 0x1234, 2, self.PASS), (b"uprobe_event", cg.TRACEFS_MAGIC, 2, self.PASS),
                                        (b"uprobe_events2", cg.TRACEFS_MAGIC, 2, self.PASS),
                                        (b"tracing_on", cg.TRACEFS_MAGIC, 2, self.PASS), (b"", cg.TRACEFS_MAGIC, 2, self.PASS)):
            self.assertEqual(self.put_probe("file", name=name, magic=magic, mode=mode), want, (name, magic, mode))
        self.assertEqual(self.put_probe("file", unreadable=(self.NAME,)), self.PASS)

    def test_the_swap_is_looked_at_first(self):
        self.program = cg.swap_program
        for mode, want in ((1, cg.SWAP), (3, cg.SWAP), (2, cg.PROBE)):
            self.assertEqual(self.ask(FILE, flags=self.RULES, more=self.a_file() + self.around(),
                                      file=(mode, 0o100000, cg.S_SWAPFILE, 0)), (-1, {cg.CORE_MARK: want}), mode)

    def test_where_a_field_is_missing(self):
        for gone in (*cg.TRACEFS, *cg.WHERE):
            off = {**OFF, gone: None}
            self.assertEqual(self.put_probe("file", off=off), self.PASS, gone)
            self.assertEqual(self.ask(FILE, flags=self.RULES, file=(1, 0o100000, cg.S_SWAPFILE, 0), off=off),
                             (-1, {cg.CORE_MARK: cg.SWAP}), gone)

    def test_which_pmu(self):
        for pmu in range(12):
            self.assertEqual(self.put_probe("pmu", pmu=pmu), self.DENIED if pmu == self.PMU else self.PASS, pmu)
        for datum, pmu in ((0, 9), (0, 0), (5, 5), (4, 4)):
            self.assertEqual(self.ask(self.EVENT, 0, flags=self.RULES, datum=datum, more=self.an_event(pmu)), self.PASS)
        self.assertEqual(self.ask(self.EVENT, 0, flags={}, more=self.an_event(9)), self.PASS, "sin regla")

    def test_a_set_from_before(self):
        self.assertEqual(self.put_probe("pmu", session=True, maps={**MAPS, "core": None}), self.PASS)


class TheTables(unittest.TestCase):
    def test_they_are_in_the_set(self):
        by_hook = {hook: (link, build) for hook, link, build, _name in bpflsm.SEC_PROGRAMS}
        for hook, name in cg.HOOKS.items():
            self.assertEqual(bpflsm.SEC_HOOKS[hook], name)
            self.assertIn(hook, bpflsm.SEC_OPTIONAL_HOOKS)
            self.assertEqual(by_hook[hook][0], f"l_{hook}")
            self.assertIn(f"l_{hook}", bpflsm.SEC_LINKS)
            self.assertGreater(len(by_hook[hook][1](OFF, MAPS)), 16)
        self.assertEqual(bpflsm.SEC_NEW_MAPS[bpflsm.CORE_SCHEMA], ("killed", "core", "coreok", "swaps"))
        self.assertEqual(bpflsm.SEC_NEW_MAPS[bpflsm.VOUCH_SCHEMA], ("coreok", "corepid"))
        self.assertLessEqual(bpflsm.TRY_SCHEMA, bpflsm.SET_SCHEMA)
        self.assertGreaterEqual(bpflsm.SET_SCHEMA, bpflsm.VOUCH_SCHEMA)
        self.assertEqual([bpflsm.SEC_MAP_SPECS[n][:3] for n in cg.MAPS],
                         [(4, cg.RULE.size, cg.MAX_RULES), (16, 4, cg.MAX_OK), (4, 4, cg.MAX_SWAPS), (16, 4, cg.MAX_PIDS)])
        for n in cg.MAPS:
            self.assertIn(n, bpflsm.SEC_RDONLY_PROG)
            self.assertIn(n, bpflsm.SEC_OPTIONAL)
        self.assertLessEqual(len(cg.NAMES), cg.MAX_RULES)

    def btf(self, reasons=OFF["reasons"], gone=()):
        fields = {("file", "f_mode"): 8, ("inode", "i_flags"): 12, ("inode", "i_mode"): 0, ("inode", "i_rdev"): 0x5C,
                  ("task_struct", "loginuid"): 0x30, ("task_struct", "mm"): 0x38, ("mm_struct", "exe_file"): 0x40,
                  **{at: 8 * i for i, at in enumerate((
                      ("task_struct", "real_parent"), ("task_struct", "fs"), ("fs_struct", "root"), ("path", "dentry"),
                      ("task_struct", "thread_pid"), ("pid", "level"), ("pid", "numbers"), ("upid", "ns"),
                      ("pid_namespace", "child_reaper"), ("task_struct", "cgroups"), ("css_set", "dfl_cgrp"), ("cgroup", "level"),
                      ("cgroup", "kn"), ("cgroup", "self"), ("cgroup_subsys_state", "parent"), ("kernfs_node", "name"),
                      ("perf_event", "attr"), ("perf_event_attr", "type"), ("task_struct", "sessionid"), ("file", "f_path"),
                      ("dentry", "d_name"), ("super_block", "s_magic"), ("qstr", "name")))}}
        return types.SimpleNamespace(member=lambda s, f: None if f in gone else fields.get((s, f)), types=True), reasons

    def test_what_each_hook_needs(self):
        for reasons, gone, want in ((OFF["reasons"], (), set()), ({}, (), {"core"}), ({"OTHER": 1}, (), {"core"}),
                                    (OFF["reasons"], ("i_flags",), {"swap"}), (OFF["reasons"], ("loginuid", "mm"), set()),
                                    (OFF["reasons"], ("attr",), {"probe"}), (OFF["reasons"], ("s_magic", "sessionid"), set()),
                                    *((OFF["reasons"], (field,), {"trace", "probe"})
                                      for field in ("child_reaper", "ns", "self", "name"))):
            btf, known = self.btf(reasons, gone)
            with mock.patch.object(kshield, "enum_values", lambda t, name: known), \
                    mock.patch.object(modguard, "kexec_regs", lambda t: REGS):
                hooks, extra = cg.needs(btf)
            self.assertEqual({h for h, need in hooks.items() if None in need.values()}, want)
            asked = hooks["core"]["reasons"] or {}
            self.assertEqual("LOCKDOWN_KPROBES" in asked, "LOCKDOWN_KPROBES" in known and "trace" not in want, gone)
            self.assertEqual("LOCKDOWN_KCORE" in asked, "LOCKDOWN_KCORE" in known)
            self.assertEqual((extra["s_magic"], extra["sessionid"]) == (None, None), "s_magic" in gone)
            self.assertEqual(extra["kexec_regs"], REGS)
            self.assertEqual(extra["loginuid"], None if "loginuid" in gone else 0x30)
        for machine, calls in (("x86_64", (167, 168)), ("aarch64", (224, 225)), ("riscv64", None)):
            with mock.patch.object(kshield, "enum_values", lambda t, name: known), \
                    mock.patch.object(modguard, "kexec_regs", lambda t: REGS), \
                    mock.patch.object(cg.os, "uname", lambda: types.SimpleNamespace(machine=machine)):
                self.assertEqual(cg.needs(btf)[1]["swap_calls"], calls)


class WhatThisServerUses(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.journal = {"got": None, "thread": None, "at": 0.0, "asked": 0}
        for p in (mock.patch.object(cg, "_journal", self.journal),
                  mock.patch.object(cg.os, "uname", lambda: types.SimpleNamespace(release="6.12.0", machine="x86_64"))):
            p.start()
            self.addCleanup(p.stop)

    def put(self, path, text=""):
        path = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def test_the_modules_without_a_good_signature(self):
        for name, taint in (("nvidia", "POE\n"), ("ext4", "\n"), ("zfs", "PO\n"), ("vboxdrv", "OE")):
            self.put(f"sys/module/{name}/taint", taint)
        os.makedirs(os.path.join(self.root, "sys/module/printk"))                              # va dentro del núcleo
        for path in ("updates/dkms/zfs.ko.xz", "updates/dkms/wire-guard.ko.zst", "extra/x.ko", "extra/notes.txt",
                     "kernel/fs/other.ko"):
            self.put(f"lib/modules/6.12.0/{path}")
        self.put("lib/modules/6.1.0/extra/older.ko")
        self.assertEqual(cg.foreign_modules(self.root), ["nvidia", "vboxdrv", "wire_guard", "x"])
        self.assertEqual(cg.foreign_modules(self.root + "/nada"), [])

    def process(self, pid, exe, fds=(), cgroup="0::/system.slice/x.service", login=str(0xFFFFFFFF), nspid=None, root=None):
        """Un proceso en self.root/proc, con esos descriptores: [(a qué apunta, su fdinfo)]."""
        self.put(f"proc/{pid}/cgroup", cgroup + "\n")
        self.put(f"proc/{pid}/loginuid", login)
        self.put(f"proc/{pid}/status", f"Name:\tx\nNSpid:\t{nspid or pid}\n")
        os.makedirs(os.path.join(self.root, f"proc/{pid}/fd"), exist_ok=True)
        os.symlink(exe, os.path.join(self.root, f"proc/{pid}/exe"))
        os.symlink(root or self.root, os.path.join(self.root, f"proc/{pid}/root"))
        for i, (to, info) in enumerate(fds):
            os.symlink(to, os.path.join(self.root, f"proc/{pid}/fd/{i}"))
            self.put(f"proc/{pid}/fdinfo/{i}", info)

    PROG = ("anon_inode:bpf-prog", "pos:\t0\nprog_type:\t2\nprog_jited:\t1\n")

    def test_who_loads_bpf_programs(self):
        from arx.modules import containers, exeid, fusefence, procid
        docker = "0::/system.slice/docker-" + "a" * 64 + ".scope"
        away = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, away, True)
        self.process(1, "/usr/lib/systemd/systemd", [self.PROG])
        self.process(10, "/usr/bin/falco", [("/dev/null", ""), self.PROG])
        self.process(11, "/usr/sbin/agente (deleted)", [("anon_inode:bpf_link", "link_type:\tperf\n")])
        self.process(12, "/usr/sbin/otro", [("anon_inode:bpf-link", "link_type:\ttracing\n")])
        self.process(13, "/usr/sbin/red", [("anon_inode:bpf-prog", "prog_type:\t3\n"), ("anon_inode:bpf_link", "link_type:\txdp\n"),
                                          ("anon_inode:bpf-map", "prog_type:\t2\n"), ("socket:[4]", "link_type:\tperf\n")])
        self.process(14, "/home/ana/x", [self.PROG])                                             # no es de root
        self.process(15, "/usr/bin/bpftrace", [self.PROG], login="1000")
        self.process(16, "/usr/bin/python3", [self.PROG], cgroup="0::/arx.slice/x.scope")
        self.process(17, "/usr/bin/python3", [self.PROG], cgroup="0::/system.slice/arx-gate.service")
        self.process(18, "/usr/bin/python3", [self.PROG])                                        # el que se salta
        self.process(20, "/app/sonda", [self.PROG], cgroup=docker, nspid="20 1", root=away)
        self.process(21, "/usr/sbin/enjaulado", [self.PROG], root=away)
        self.process(22, "/usr/bin/anidado", [self.PROG], nspid="22 1")
        self.process(23, "/usr/bin/ajeno", [self.PROG])                                          # corre otra cosa que esa ruta
        self.put("proc/self/x")
        with mock.patch.object(procid, "trusted_file", lambda p: p if p.startswith("/usr/") else None), \
                mock.patch.object(fusefence, "proc_stat", os.stat), \
                mock.patch.object(exeid, "another", lambda pid, path, proc: pid == 23), \
                mock.patch.object(containers, "image_name", lambda box: self.image):
            for self.image, name in (("falcosecurity/falco", "falcosecurity/falco"), (None, "docker")):
                self.assertEqual(cg.loaders(self.root + "/proc", {18}), (
                    ["/usr/bin/falco", "/usr/sbin/agente", "/usr/sbin/otro"], sorted([name, "chroot:enjaulado", "chroot:anidado"])))
            self.assertEqual(cg.box_of(20, self.root + "/proc"), "docker")
            self.assertIsNone(cg.box_of(10, self.root + "/proc"))
            self.assertIsNone(cg.box_of(99, self.root + "/proc"))
        self.assertEqual(cg.loaders(self.root + "/nada"), ([], []))

    def test_where_the_gate_runs(self):
        for text, want in (("0::/arx.slice/arx-gate.service\n", True), ("1:cpu:/x\n0::/arx.slice/arx-gate.service\n", True),
                           ("0::/system.slice/arx-gate.service\n", False), ("0::/arx.slice/arx-gate.service/x\n", False),
                           ("0::/\n", False), ("1:name=systemd:/arx.slice/arx-gate.service\n", False), ("", False)):
            self.assertIs(cg.in_own_units(self.put("cgroup", text)), want, text)

    def test_a_laptop(self):
        for text, want in (("10\n", True), ("9", True), ("31\n", True), ("3\n", False), ("1\n", False), ("", False),
                           ("x\n", False)):
            with mock.patch.object(cg, "CHASSIS", self.put("chassis", text)):
                self.assertIs(cg.laptop(), want, text)

    def test_what_the_journal_says(self):
        asked = []

        def run(argv, **k):
            asked.append(argv)
            return types.SimpleNamespace(stdout=out, returncode=code)
        for out, code, want in (("Starting systemd-hibernate.service\n", 0, True), ("\n", 0, False), ("", 0, False),
                                (None, 0, False), ("", 1, None)):
            with mock.patch.object(cg.runcmd, "tool", lambda name: "/usr/bin/" + name), mock.patch.object(cg.runcmd, "run", run):
                self.assertIs(cg._in_journal(), want)
        self.assertIn("--unit=systemd-hibernate.service", asked[0])
        with mock.patch.object(cg.runcmd, "tool", lambda name: None):
            self.assertIs(cg._in_journal(), False)
        with mock.patch.object(cg.runcmd, "tool", lambda name: name), \
                mock.patch.object(cg.runcmd, "run", side_effect=cg.runcmd.subprocess.TimeoutExpired("journalctl", 1)):
            self.assertIsNone(cg._in_journal())

    def test_the_guardian_asks_it_once(self):
        with mock.patch.object(cg, "CAN_HIBERNATE", self.root + "/disk"), mock.patch.object(cg, "_in_journal") as ask:
            self.assertIs(cg.hibernated(), False)
            ask.assert_not_called()
        go = threading.Event()
        with mock.patch.object(cg, "CAN_HIBERNATE", self.put("disk")), \
                mock.patch.object(cg, "_in_journal", side_effect=lambda: go.wait(10)) as ask:
            self.assertIsNone(cg.hibernated())
            self.assertIsNone(cg.hibernated())
            go.set()
            self.journal["thread"].join(10)
            self.assertIs(cg.hibernated(), True)
            ask.assert_called_once_with()

    def test_a_journal_that_does_not_answer(self):
        """Se le vuelve a preguntar al rato, unas cuantas veces."""
        with mock.patch.object(cg, "CAN_HIBERNATE", self.put("disk")), \
                mock.patch.object(cg, "_in_journal", return_value=None) as ask:
            for n in range(1, cg.ASK_JOURNAL + 1):
                for _ in range(2):
                    cg.hibernated()
                    self.journal["thread"].join(10)
                self.assertEqual(ask.call_count, n)
                self.journal["at"] -= cg.ASK_JOURNAL_S
            self.assertIs(cg.hibernated(), False)
            self.assertEqual(ask.call_count, cg.ASK_JOURNAL)

    def test_the_number_of_the_uprobe_pmu(self):
        for text, want in (("9\n", 9), ("6", 6), ("5\n", 0), ("0\n", 0), ("x\n", 0), ("", 0)):
            with mock.patch.object(cg, "UPROBE_PMU", self.put("type", text)):
                self.assertEqual(cg.uprobe_pmu(), want, text)
        with mock.patch.object(cg, "UPROBE_PMU", self.root + "/nada"):
            self.assertEqual(cg.uprobe_pmu(), 0)

    def test_the_base_that_was_kept(self):
        disks = {"week": 0, "readers": [], "reader_boxes": [], "services": []}
        none = {"loaders": [], "boxes": [], **disks}
        self.assertEqual(cg.clean_base({"modules": ["b", "a", "a"], "hibernate": "used", "at": 5, "x": 1}),
                         {"modules": ["a", "b"], **none, "hibernate": "used", "at": 5})
        self.assertEqual(cg.clean_base({"modules": [], "loaders": ["/b", "/a", "c", 7], "boxes": ["x", "x"], "hibernate": ""}),
                         {"modules": [], "loaders": ["/a", "/b"], "boxes": ["x"], "hibernate": "", "at": 0, **disks})
        for ran, want in ((5, 5), (-1, 0), (10 ** 9, 7 * 86400), (True, 0), ("5", 0), (5.5, 0)):
            self.assertEqual(cg.clean_base({"modules": [], "week": ran})["week"], want, ran)
        self.assertEqual({k: cg.clean_base({"modules": [], "readers": ["/b", "/a", "c", 7], "reader_boxes": ["x", "x", "y" * 200]})[k]
                          for k in cg.READERS}, {"readers": ["/a", "/b"], "reader_boxes": ["x", "y" * 128]})
        self.assertEqual({k: cg.clean_base({"modules": [], "loaders": "/a", "boxes": 3})[k] for k in none}, none)
        for how, want in ((None, None), ("", ""), ("accepted", "accepted"), ("laptop", ""), (True, "")):
            self.assertEqual(cg.clean_base({"modules": [], "hibernate": how, "at": "x"}),
                             {"modules": [], **none, "hibernate": want, "at": 0}, how)
        self.assertEqual(cg.clean_base({"modules": []})["hibernate"], None)
        for bad in (None, [], {}, {"modules": "zfs"}):
            self.assertIsNone(cg.clean_base(bad))
        core = {"modules": ["zfs"], **none, "hibernate": "", "at": 3}
        self.assertEqual(procguard.clean_base({"ha": [], "at": 1, "core": core})["core"], core)
        self.assertNotIn("core", procguard.clean_base({"ha": [], "at": 1, "core": 7}))

    def test_what_setup_was_told(self):
        for cfg, want in (({"kernel": {"hibernate": "allow"}}, True), ({"kernel": {"hibernate": "ask"}}, False),
                          ({"kernel": {"hibernate": True}}, False), ({"kernel": 3}, False), ({}, False), (None, False)):
            self.assertIs(cg.wanted(cfg), want)

    def test_the_devices_of_the_swap(self):
        for resume, offset, want in (("8:3\n", "0\n", {1, kguard.kernel_dev(8, 3)}), ("0:0\n", "0\n", {1}),
                                     ("8:3\n", "34816\n", {1}), ("", "", {1}), ("8:3\n", "", {1, kguard.kernel_dev(8, 3)})):
            with mock.patch.object(cg, "RESUME", self.put("resume", resume)), \
                    mock.patch.object(cg, "RESUME_OFFSET", self.put("offset", offset)), \
                    mock.patch.object(kshield, "swap_devices", lambda: {1}):
                self.assertEqual(cg.swap_ids(), want, (resume, offset))


class TheRules(unittest.TestCase):
    CLEAN = {"modules": [], "loaders": [], "boxes": [], "hibernate": "", "at": 1}

    def test_a_server_that_used_none_of_it(self):
        self.assertEqual(cg.rules(self.CLEAN, True), {
            cg.KCORE: S | O, cg.DEVMEM: S, cg.HIBERNATE: S | O | QUIET, cg.SWAP: S | O | TOOLS, cg.MODULE: S | O,
            cg.KEXEC: S | O, cg.CRASH: S | TELL, cg.TRACE: S | O, cg.PROBE: S | O, cg.BPFREAD: S, cg.BPFWRITE: S | O})

    def test_what_changes_them(self):
        self.assertEqual(cg.rules(self.CLEAN, False)[cg.DEVMEM], S | O)
        self.assertEqual(cg.rules(self.CLEAN, None)[cg.DEVMEM], S)
        for how in ("used", "accepted", None):
            self.assertEqual(cg.rules({**self.CLEAN, "hibernate": how}, True)[cg.HIBERNATE], 0, how)
        self.assertEqual(cg.rules({**self.CLEAN, "modules": ["zfs"]}, True)[cg.MODULE], S | TELL)
        self.assertEqual(set(cg.rules(self.CLEAN, True, memory=False)), {cg.MODULE, cg.KEXEC, cg.CRASH})
        self.assertEqual(set(cg.rules(self.CLEAN, True, code=False)),
                         {cg.KCORE, cg.DEVMEM, cg.HIBERNATE, cg.SWAP, cg.TRACE, cg.PROBE, cg.BPFREAD, cg.BPFWRITE})
        boxed = {**self.CLEAN, "boxes": ["falco"]}
        for base, units, want in ((boxed, True, S | O | BOXES), (self.CLEAN, False, S), (boxed, False, S | BOXES),
                                  ({**self.CLEAN, "loaders": ["/usr/bin/x"]}, True, S | O)):
            got = cg.rules(base, True, units=units)
            self.assertEqual((got[cg.TRACE], got[cg.PROBE]), (want, want))

    def test_the_executables(self):
        paths = {"/usr/sbin/makedumpfile": kshield.X_KCORE, "/usr/sbin/blkid": kshield.X_SWAP,
                 "/usr/bin/runc": kshield.X_RUNTIME, "/opt/x": kshield.X_DEVMEM | kshield.X_SWAP}
        named = lambda learned: ({p: n for p, n in paths.items() if p != "/opt/x"}, learned)  # noqa: E731
        with mock.patch.object(kshield, "exempt_sets", named), \
                mock.patch.object(cg, "file_ids", lambda want: {p: p.encode() for p in want}):
            self.assertEqual(cg.allowed({"/opt/x": paths["/opt/x"]}),
                             {b"/usr/sbin/makedumpfile": 1 << cg.KCORE, b"/usr/sbin/blkid": 1 << cg.SWAP,
                              b"/opt/x": 1 << cg.DEVMEM | 1 << cg.SWAP + cg.SERVICE})
        for tool in ("systemd-logind", "systemd-sleep", "swapon", "btrfs"):
            self.assertIn(tool, kshield.SWAP_TOOLS)
        self.assertIn("systemd-nsresourced", kshield.BPF_TOOLS)

    def test_the_executables_that_load_bpf_programs(self):
        from arx.modules import procid
        both = 1 << cg.TRACE | 1 << cg.PROBE
        exempt = {"/usr/bin/falco": kshield.X_BPFREAD, "/usr/bin/agente": kshield.X_SWAP}
        with mock.patch.object(kshield, "exempt_sets", lambda learned: (exempt, {})), \
                mock.patch.object(procid, "trusted_file", lambda p: None if p.startswith("/home") else p), \
                mock.patch.object(cg, "file_ids", lambda want: {p: p.encode() for p in want}):
            self.assertEqual(cg.allowed(None, ["/usr/bin/agente", "/usr/bin/tetragon", "/home/x"]), {
                b"/usr/bin/falco": both, b"/usr/bin/agente": both | 1 << cg.SWAP, b"/usr/bin/tetragon": both})


class TheBase(unittest.TestCase):
    def setUp(self):
        self.c, self.there, self.bpf = cg.CoreGuard(), ["zfs"], ([], [])
        for p in (mock.patch.object(cg, "foreign_modules", lambda: list(self.there)),
                  mock.patch.object(cg, "loaders", lambda skip: self.bpf)):
            p.start()
            self.addCleanup(p.stop)

    def look(self, had, window=False, trusted=True, wish=False, now=100.0):
        base, added = self.c.look(had, now, window, trusted, wish)
        return None if base is None else {k: base[k] for k in ("modules", "hibernate")}, added

    def test_the_first_time(self):
        for told, wish, how in ((None, False, None), (True, False, "used"), (False, False, ""), (None, True, "accepted"),
                                (True, True, "accepted")):
            self.c.told = told
            got = self.look(None, wish=wish)
            self.assertEqual(got[0], {"modules": ["zfs"], "hibernate": how})
            self.assertEqual(got[1], {"modules": ["zfs"], **({"hibernate": how} if how else {})})
            self.assertIs(self.c.hibernates(), how != "")

    def test_who_already_loaded_bpf_programs(self):
        self.there, self.c.told, self.bpf = [], False, (["/usr/bin/falco"], ["agente"])
        base, added = self.c.look(None, 100.0, False, True, skip={5})
        self.assertEqual((base["loaders"], base["boxes"], added),
                         (["/usr/bin/falco"], ["agente"], {"loaders": ["/usr/bin/falco"], "boxes": ["agente"]}))
        self.assertTrue(self.c.usual("agente"))
        self.assertFalse(self.c.usual("otro"))
        self.assertFalse(self.c.usual(None))
        self.bpf = (["/usr/bin/tetragon"], ["agente", "otro"])
        self.assertEqual(self.c.look(base, 200.0, False, True), (base, {}))
        got, added = self.c.look(base, 300.0, True, True)
        self.assertEqual((got["loaders"], got["boxes"]), (["/usr/bin/falco", "/usr/bin/tetragon"], ["agente", "otro"]))
        self.assertEqual(added, {"loaders": ["/usr/bin/tetragon"], "boxes": ["otro"]})

    def test_when_one_of_them_is_updated(self):
        """En cuanto el fichero es otro, los mapas se escriben de nuevo."""
        self.bpf, now = (["/usr/bin/falco"], []), {"/usr/bin/falco": 1, "/opt/x": 1, "/opt/y": 1}
        self.c.look(None, 100.0, False, True)
        self.c.base = {**self.c.base, "readers": ["/usr/sbin/nvme"], "services": ["swap /usr/sbin/dmidecode"]}
        now |= {"/usr/sbin/nvme": 1, "/usr/sbin/dmidecode": 1}
        with mock.patch.object(cg, "signature", lambda paths: tuple(now[p] for p in paths)), \
                mock.patch.object(cg, "grants", lambda learned, *a: dict.fromkeys(learned, 1)):
            learned = {"/opt/x": kshield.X_BPFREAD | kshield.X_SWAP, "/opt/y": kshield.X_SWAP}
            self.c.prepare(learned)
            self.assertFalse(self.c.due(101.0, False))
            for path in now:
                now[path] += 1
                self.assertEqual((self.c.stale(), self.c.due(101.0, False)), (True, False), path)
                self.c.prepare(learned)
                self.assertFalse(self.c.stale())
        self.assertEqual(cg.signature(["/no/existe"]), (None,))

    def test_the_guardian_says_it_later(self):
        for told, want, added in ((True, "used", {"hibernate": "used"}), (False, "", {})):
            self.c.told, self.c.base, self.c.at = None, None, None
            self.look(None)
            had = self.c.base
            self.assertFalse(self.c.due(101.0, False))
            self.c.told = told
            self.assertTrue(self.c.due(101.0, False))
            self.assertEqual(self.look(had), ({"modules": ["zfs"], "hibernate": want}, added))
            self.assertFalse(self.c.due(101.0, False))

    def test_once_kept_it_only_grows_with_a_window(self):
        had = {"modules": ["zfs"], "loaders": [], "boxes": [], "hibernate": "", "at": 1, "week": 5, "readers": ["/x"]}
        self.there, self.c.told = ["nvidia"], True
        kept = {"modules": ["zfs"], "hibernate": ""}
        self.assertEqual(self.look(had, wish=True), (kept, {}))
        self.assertIs(self.c.hibernates(), False)
        both = {"modules": ["nvidia", "zfs"], "hibernate": ""}
        self.assertEqual(self.look(had, window=True), (both, {"modules": ["nvidia"]}))
        self.assertEqual((self.c.base["week"], self.c.base["readers"]), (5, ["/x"]), "lo de los discos, como estaba")
        self.assertEqual(self.look(had), (both, {"modules": ["nvidia"]}), "la ventana se acaba de cerrar")
        self.assertEqual(self.look(had), (kept, {}))

    def test_while_the_state_is_not_checked(self):
        self.assertEqual(self.look(None, trusted=False), (None, {}))
        self.assertEqual(self.c.base["modules"], ["zfs"])
        self.there = ["nvidia", "zfs"]
        self.assertEqual(self.look(None, trusted=False), (None, {}))
        self.assertEqual(self.c.base["modules"], ["zfs"], "vale lo que vio al empezar")
        self.assertEqual(self.look(None)[0]["modules"], ["nvidia", "zfs"])

    def test_what_an_account_decides(self):
        base = {"modules": ["zfs"], "hibernate": "used", "at": 1}
        self.assertEqual({k: v for k, v in cg.hibernation(base, False).items() if k != "at"},
                         {"modules": ["zfs"], "hibernate": ""})
        self.assertEqual(cg.hibernation(base, True)["hibernate"], "accepted")
        self.assertIsNone(cg.hibernation(None, True))


class Sec:
    """Un conjunto con sus mapas."""

    def __init__(self, **links):
        self.fds = {"core": 1, "coreok": 2, "swaps": 3, "corepid": 4, **{f"l_{h}": 9 for h in cg.HOOKS}, **links}
        self.maps = {1: {}, 2: {}, 3: {}, 4: {}}
        self.wrote = []


class TheMaps(unittest.TestCase):
    BASE = {"modules": [], "loaders": [], "boxes": [], "hibernate": "", "at": 1, "week": 0, "readers": ["/usr/sbin/nvme"],
            "reader_boxes": []}

    def setUp(self):
        self.c, self.sec, self.full, self.units = cg.CoreGuard(), Sec(), False, True
        self.grants = cg.grants
        self.c.base = dict(self.BASE)
        self.ok, self.c.nodes = {b"k" * 16: 1 << cg.SWAP}, {0x800003: cg.SWAP}

        def update(fd, k, v, flags=0):
            if self.full:
                raise OSError(1, "no")
            self.sec.maps[fd][k] = v
            self.sec.wrote.append((fd, k))
        for p in (mock.patch.object(bpflsm, "map_update", update),
                  mock.patch.object(bpflsm, "map_delete", lambda fd, k: self.sec.maps[fd].pop(k)),
                  mock.patch.object(bpflsm, "map_items", lambda fd, *spec: dict(self.sec.maps[fd])),
                  mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 100),
                  mock.patch.object(cg, "grants", lambda learned, trusted, readers, services: {} if (
                      trusted, readers, services) == (self.c.base["loaders"], ["/usr/sbin/nvme"], ()) else None),
                  mock.patch.object(cg, "_by_key", lambda want: None if want is None else self.ok),
                  mock.patch.object(cg, "in_own_units", lambda: self.units),
                  mock.patch.object(kshield, "strict_devmem", lambda: True), mock.patch.object(cg, "uprobe_pmu", lambda: 9)):
            p.start()
            self.addCleanup(p.stop)

    def rule(self, code):
        """(qué se hace, el dato, hasta cuándo la ventana de todo, hasta cuándo la de módulos, de quién es)."""
        return cg.RULE.unpack(self.sec.maps[1][u32(code)])

    def test_what_goes_in(self):
        self.c.prepare(None)
        self.c.open()
        self.assertTrue(self.c.apply(self.sec))
        self.assertEqual({k: self.rule(k) for k in cg.NAMES if k != cg.DISK}, {
            k: (f, 9 if k == cg.PROBE else 0, 0, 0, cg.NOBODY) for k, f in cg.rules(self.BASE, True, week=True).items()})
        self.assertEqual((self.sec.maps[2], self.sec.maps[3]), ({b"k" * 16: u32(1 << cg.SWAP)}, {u32(0x800003): u32(cg.SWAP)}))
        self.assertEqual([fd for fd, _k in self.sec.wrote], [2, 3] + [1] * 11, "lo que pasa, antes que lo que se niega")
        self.assertEqual(self.c.flags(), cg.rules(self.BASE, True, week=True))
        self.sec.wrote.clear()
        self.assertTrue(self.c.apply(self.sec))
        self.assertEqual(self.sec.wrote, [])

    def test_what_is_no_longer_there(self):
        self.c.prepare(None)
        self.c.apply(self.sec)
        self.ok, self.c.nodes = {}, {}
        self.c.prepare(None, memory=False)
        self.c.apply(self.sec)
        self.assertEqual((self.sec.maps[2], self.sec.maps[3]), ({}, {}))
        self.assertEqual(set(self.c.flags()), {cg.MODULE, cg.KEXEC, cg.CRASH})

    def test_the_window(self):
        self.c.prepare(None)
        self.c.open(5 * 10 ** 9, 9 * 10 ** 9, (1000, 3))
        self.c.apply(self.sec)
        self.assertEqual({self.rule(k)[2:] for k in cg.NAMES if k != cg.DISK}, {(5 * 10 ** 9 - 100, 9 * 10 ** 9 - 100, 1000 | 3 << 32)})
        self.sec.wrote.clear()
        self.c.open(5 * 10 ** 9 - 1000, 9 * 10 ** 9 + 1000, (1000, 3))          # el mismo plazo, calculado otra vez
        self.c.apply(self.sec)
        self.assertEqual(self.sec.wrote, [])
        self.c.open(5 * 10 ** 9, 7 * 10 ** 9, (1000, 4))
        self.c.apply(self.sec)
        self.assertEqual(self.rule(cg.KCORE)[2:], (5 * 10 ** 9 - 100, 7 * 10 ** 9 - 100, 1000 | 4 << 32))
        self.c.open(0, 7 * 10 ** 9)
        self.c.apply(self.sec)
        self.assertEqual(self.rule(cg.KCORE)[2:], (0, 7 * 10 ** 9 - 100, cg.NOBODY))
        self.c.open()
        self.c.apply(self.sec)
        self.assertEqual(self.rule(cg.KCORE)[2:], (0, 0, cg.NOBODY))
        for session in ((1000, None), (None, 3), (cg.NOBODY, 3), (1000, cg.NOBODY), None):
            self.c.open(0, 7 * 10 ** 9, session)
            self.assertEqual(self.c.whose, cg.NOBODY, session)

    def test_a_window_that_closes_at_once(self):
        """Cerrada es cerrada, aunque le quedara menos de lo que se redondea."""
        self.c.open(150, 150, (1000, 3))
        self.assertEqual(self.c.until, (50, 50))
        self.c.open()
        self.assertEqual(self.c.until, (0, 0))

    def test_a_gate_that_comes_back(self):
        self.c.prepare(None)
        self.c.open(9 * 10 ** 9, 9 * 10 ** 9, (1000, 3))
        self.c.apply(self.sec)
        back = cg.CoreGuard()                                    # aún no ha mirado este servidor
        back.open()
        self.assertTrue(back.apply(self.sec))
        self.assertEqual(self.rule(cg.KCORE), (S | O | cg.VOUCH, 0, 0, 0, cg.NOBODY), "lo que había, sin la ventana que ya no está")
        self.assertEqual(self.rule(cg.PROBE)[:2], (S | O | cg.VOUCH, 9))
        self.assertEqual(self.sec.maps[2], {b"k" * 16: u32(1 << cg.SWAP)})

    def test_what_was_checked(self):
        """Lo comprobado va con lo demás, y un gate que vuelve lo deja como está hasta que lo comprueba otra vez."""
        self.c.vouched, self.c.pids = {b"k" * 16: cg.VOUCHED, b"v" * 16: cg.VOUCHED}, {b"p" * 16: u32(1)}
        self.c.prepare(None)
        self.c.apply(self.sec)
        want = {b"k" * 16: u32(1 << cg.SWAP | cg.VOUCHED), b"v" * 16: u32(cg.VOUCHED)}
        self.assertEqual((self.sec.maps[2], self.sec.maps[4]), (want, {b"p" * 16: u32(1)}))
        self.assertEqual([fd for fd, _k in self.sec.wrote][:4], [4, 2, 2, 3])
        back = cg.CoreGuard()
        for base in (None, dict(self.BASE)):
            back.base = base
            self.ok = {} if base else self.ok
            back.prepare(None)
            self.assertTrue(back.apply(self.sec))
            self.assertEqual(self.sec.maps[4], {b"p" * 16: u32(1)})
        self.assertEqual(self.sec.maps[2], {k: u32(cg.VOUCHED) for k in want}, "lo que era de la base sale de ella")
        back.vouched, back.pids = {}, {}
        back.apply(self.sec)
        self.assertEqual((self.sec.maps[2], self.sec.maps[4]), ({}, {}))
        with mock.patch.object(cg, "MAX_OK", 2):
            self.ok, back.vouched = {b"k" * 16: 1}, {b"a" * 16: cg.VOUCHED, b"b" * 16: cg.VOUCHED}
            back.prepare(None)
            back.apply(self.sec)
            self.assertEqual((set(self.sec.maps[2]), back.status()["cut"]), ({b"k" * 16, b"a" * 16}, 1))

    def test_the_end_of_that_week(self):
        self.c.base["week"] = rawdisk.WEEK_S
        self.c.prepare(None)
        self.c.apply(self.sec)
        self.assertEqual(self.c.flags(), cg.rules(self.BASE, True))
        self.assertFalse(any(f & cg.VOUCH for f in self.c.flags().values()))

    def test_when_it_cannot_be_written(self):
        self.c.prepare(None)
        self.full = True
        self.assertFalse(self.c.apply(self.sec))
        self.assertEqual((self.c.flags(), self.c.status()["on"]), ({}, False))
        self.full = False
        self.assertTrue(self.c.apply(self.sec))
        self.assertFalse(self.c.apply(types.SimpleNamespace(fds={"core": 1})))
        self.assertFalse(self.c.apply(None))

    def test_the_status(self):
        self.c.prepare(None)
        self.sec = Sec(l_swap=None)
        self.c.apply(self.sec)
        with mock.patch.object(cg, "can_hibernate", lambda: True), mock.patch.object(cg, "laptop", lambda: True):
            st = self.c.status()
            self.assertEqual((st["on"], st["missing"], st["base"], st["ask"]), (True, ["swap"], self.BASE, True))
            self.assertEqual(st["rules"]["swap"], S | O | TOOLS | cg.VOUCH)
            self.c.base = {**self.BASE, "hibernate": "used"}
            self.assertIs(self.c.status()["ask"], False)
        self.assertIs(st["units"], True)
        self.units = False
        self.c.prepare(None)
        self.assertIs(self.c.status()["units"], False)
        self.assertEqual(self.c._want["core"][u32(cg.TRACE)], (S, 0))

    def test_what_a_service_of_a_package_does_that_week(self):
        self.c.prepare(None)
        self.c.apply(self.sec)
        a = lambda code, **k: {"target": code | cg.WIDE, "exe": "/usr/sbin/dmidecode", "session": False, **k}  # noqa: E731
        with mock.patch.object(rawdisk, "usual", lambda p: p == "/usr/sbin/dmidecode"), \
                mock.patch.object(cg, "foreign_modules", lambda: ["zfs"]):
            for e in (a(cg.SWAP, session=True), a(cg.SWAP, box="x"), a(cg.SWAP, exe="/usr/bin/python3"), a(cg.CRASH),
                      a(cg.SWAP, exe=None)):
                self.assertFalse(self.c.goes(e), e)
            self.assertFalse(any(self.c.new.values()))
            self.assertTrue(self.c.goes(a(cg.SWAP)))
            self.assertFalse(self.c.expected())
            self.assertTrue(self.c.goes(a(cg.MODULE)))
            self.assertTrue(self.c.expected())
            base, added = self.c.week(self.BASE, 0.0, True)
            self.assertEqual(added, {"services": ["swap /usr/sbin/dmidecode"], "modules": ["zfs"]})
            self.c.new["services"].add("kcore /usr/bin/otro")               # otro hilo, mientras se guardaba
            self.c.kept(base)
            self.assertEqual((self.c.new["services"], self.c.new["modules"]), ({"kcore /usr/bin/otro"}, set()))
            self.c.base = {**base, "week": rawdisk.WEEK_S}
            self.assertFalse(self.c.goes(a(cg.SWAP)))
        self.assertEqual(cg.clean_base(base)["services"], ["swap /usr/sbin/dmidecode"])
        self.assertEqual(cg.clean_base({**base, "services": ["swap", "x /a", "swap a", 3, "swap /b"]})["services"], ["swap /b"])

    def test_what_a_service_was_seen_doing(self):
        with mock.patch("arx.modules.procid.trusted_file", lambda p: None if p == "/tmp/x" else (1, 2)), \
                mock.patch.object(kshield, "exempt_sets", lambda learned: ({}, {})):
            got = self.grants(None, services=["swap /usr/sbin/a", "kcore /usr/sbin/a", "swap /tmp/x"])
        bits = 1 << cg.SWAP + cg.SERVICE | 1 << cg.KCORE + cg.SERVICE
        self.assertEqual(got.get("/usr/sbin/a"), bits)
        self.assertNotIn("/tmp/x", got)
        self.assertTrue(cg.lets(bits, cg.KCORE, False))
        self.assertFalse(cg.lets(bits, cg.KCORE, True))

    def test_what_is_told_once(self):
        """La lectura del swap que kshield apunta y deja pasar, y que niega el programa de aquí, la dice este módulo."""
        ev = {"hook": "swapread", "denied": False, "class": "service"}
        self.assertFalse(self.c.tells(ev))
        self.c.prepare(None)
        self.c.apply(self.sec)
        with mock.patch.object(cg.time, "monotonic_ns", lambda: 10 ** 9):
            for e, want in ((ev, True), ({**ev, "class": "admin"}, True), ({**ev, "denied": True}, False),
                            ({**ev, "hook": "memopen"}, False)):
                self.assertIs(self.c.tells(e), want, e)
            self.c.open(2 * 10 ** 9)
            self.assertFalse(self.c.tells({**ev, "loginuid": 1001}))
            for session, login, want in (((1000, 3), None, False), ((1000, 3), 1000, False), ((1000, 3), 1001, True),
                                         ((1000, 3), 0, True), (None, None, False), (None, 1000, True)):
                self.c.open(0, 2 * 10 ** 9, session)
                self.assertIs(self.c.tells({**ev, "loginuid": login}), want, (session, login))
            self.c.open()
            self.c.prepare(None, memory=False)
            self.c.apply(self.sec)
            self.assertFalse(self.c.tells(ev))


class InTheKeeper(unittest.TestCase):
    def setUp(self):
        self.k = k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.cfg, k.auth, k.unlocked_until, k.mod_unlocked_until, k.events = {}, {}, 0.0, 0.0, []
        k.lock, k.state_lock = threading.Lock(), threading.RLock()
        k._seal_ready, k._auth_recheck, k._state_unverified = True, None, False
        k._persist_auth = mock.Mock(return_value=True)
        k._sync_memlock = mock.Mock()
        k.memlock = lambda: self.memory
        k.sec, k._registered, self.there, self.memory = Sec(), lambda: True, [], True
        self.applied, self.looked = [], []
        self.bpf, self.skipped = ([], []), []
        for p in (mock.patch.object(cg, "foreign_modules", lambda: list(self.there)),
                  mock.patch.object(cg, "loaders", lambda skip: self.skipped.append(skip) or self.bpf),
                  mock.patch.object(selfprotect, "_main_pid", lambda unit: 7 if unit == "arx.service" else None),
                  mock.patch.object(cg.CoreGuard, "apply", lambda c, sec: self.applied.append((sec, c.until, c._want, c.whose))),
                  mock.patch.object(cg, "grants", lambda *a: {}),
                  mock.patch.object(cg.CoreGuard, "disks", lambda c, *a: self.looked.append(a)),
                  mock.patch.object(kshield, "strict_devmem", lambda: True),
                  mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 0)):
            p.start()
            self.addCleanup(p.stop)

    @contextlib.contextmanager
    def window(self, field, until):
        setattr(self.k, field, until)
        try:
            yield
        finally:
            setattr(self.k, field, 0.0)

    def core(self):
        return {k: v for k, v in self.k.auth["host"]["core"].items() if k != "at"}

    def test_the_first_round(self):
        self.there = ["zfs"]
        self.k._core().told = False
        self.k._sync_core()
        self.assertEqual(self.core(), {"modules": ["zfs"], "loaders": [], "boxes": [], "hibernate": "", "week": 0, "readers": [],
                                       "reader_boxes": [], "services": []})
        self.assertEqual(self.skipped, [{7, os.getpid()}])
        self.assertEqual([(e["action"], e["added"], e["later"]) for e in self.k.events],
                         [("self_host_core", {"modules": ["zfs"]}, False)])
        self.k._persist_auth.assert_called_once_with()
        self.k._sync_memlock.assert_called_once_with()
        (sec, until, want, whose), = self.applied
        self.assertEqual((sec, until, want["core"][u32(cg.MODULE)], whose), (self.k.sec, (0, 0), (S | TELL, 0), cg.NOBODY))
        self.k._sync_core()
        self.k._persist_auth.assert_called_once_with()
        self.assertEqual((len(self.k.events), len(self.applied)), (1, 2))

    def test_a_state_that_is_not_checked(self):
        for field, value in (("_seal_ready", False), ("_auth_recheck", {}), ("_state_unverified", True)):
            with mock.patch.object(self.k, field, value):
                self.k.__dict__.pop("_coreguard", None)
                self.k._sync_core()
                self.assertEqual(self.k.auth, {}, field)
        self.k._persist_auth.assert_not_called()
        self.assertEqual((self.k.events, len(self.applied)), ([], 3))

    def test_the_settings_of_the_gate(self):
        self.memory, self.k.cfg = False, {"modules": {"guard": "observe"}}
        self.k._sync_core()
        self.assertEqual(self.applied[0][2]["core"], {})

    def test_beside_what_procguard_keeps(self):
        self.k.sg = types.SimpleNamespace(procguard=mock.Mock())
        self.k._sync_core()
        core = self.k.auth["host"]["core"]
        with mock.patch.object(procguard, "ha_running", lambda: {"sbd": True}), \
                mock.patch.object(procguard, "own_places", list), \
                mock.patch.object(procguard, "memory_daemons", lambda: (frozenset(), True)):
            self.k._sync_host()
        self.assertEqual((self.k.auth["host"]["ha"], self.k.auth["host"]["core"]), (["sbd"], core))
        self.assertEqual([(e["action"], e["later"]) for e in self.k.events], [("self_host_ha", False)])
        self.assertIs(self.k._keep_core({**core, "modules": ["x"]}, core), True)
        self.assertEqual(self.k.auth["host"]["ha"], ["sbd"])
        self.assertIs(self.k._keep_core(core, core), False, "ya no es lo que había")

    def test_a_module_in_a_window(self):
        self.k._sync_core()
        self.there = ["zfs"]
        self.k._sync_core()
        self.assertEqual(self.core()["modules"], [])
        for i, field in enumerate(("unlocked_until", "mod_unlocked_until")):
            with self.window(field, selfprotect.time.time() + 60):
                self.k._sync_core()
                self.assertGreater(self.applied[-1][1][i], selfprotect.time.monotonic_ns() + 50 * 10 ** 9, field)
                self.assertEqual(self.applied[-1][1][1 - i], 0)
            self.assertEqual(self.core()["modules"], sorted(self.there))
            self.k._sync_core()
            self.assertEqual(self.applied[-1][1], (0, 0))
            self.there = [*self.there, field]
        self.assertEqual([e["later"] for e in self.k.events], [True, True])
        self.there, self.bpf = self.core()["modules"], (["/usr/bin/falco"], [])
        with self.window("unlocked_until", selfprotect.time.time() + 60):
            self.k._sync_core()
        self.assertEqual(self.core()["loaders"], ["/usr/bin/falco"])
        self.assertEqual((self.k.events[-1]["added"], self.k.events[-1]["later"]), ({"loaders": ["/usr/bin/falco"]}, True))

    def test_whose_window_it_is(self):
        for mw, whose in ((None, cg.NOBODY), ({"loginuid": 1000, "ses": 3}, 1000 | 3 << 32),
                          ({"loginuid": None, "ses": None}, cg.NOBODY)):
            self.k.mod_window = mw
            self.k._core_window()
            self.assertEqual(self.applied[-1][3], whose, mw)

    def test_only_a_registered_gate_writes(self):
        for sec, registered in ((None, True), (Sec(), False), (Sec(), None)):
            self.k.sec, self.k._registered = sec, lambda r=registered: r
            self.k._core_window()
        self.assertEqual(self.applied, [])

    def hibernate(self, allow, **grant):
        g = {"full": True, "perm": "configure", "op": accounts._slug(f"protect hibernate {'allow' if allow else 'ask'}"),
             "account": "ana", **grant}
        self.k._grant = lambda token, pid, use=None: g if use == "hibernate" else None
        return self.k._hibernate({"allow": allow, "grant": "x"}, 9)

    def test_an_account_decides_about_hibernating(self):
        self.assertEqual(self.hibernate(True), {"ok": False, "why": "wait"})
        self.k._core().told = False
        self.k._sync_core()
        for allow, how in ((True, "accepted"), (False, "")):
            self.assertEqual(self.hibernate(allow), {"ok": True, "allow": allow})
            self.assertEqual(self.core()["hibernate"], how)
            self.assertIs(self.k._core().hibernates(), allow)
            self.assertEqual((self.k.events[-1]["action"], self.k.events[-1]["account"]), ("self_hibernate", "ana"))
        for bad in ({"full": False}, {"perm": "decide"}, {"op": accounts._slug("protect hibernate ask")}):
            self.assertEqual(self.hibernate(True, **bad), {"ok": False, "why": "grant"}, bad)
        self.assertEqual(self.core()["hibernate"], "")

    def test_what_the_guardian_says(self):
        self.k.sg = None
        self.k._sync_core()
        for said in (None, "yes", 1):
            self.k.set_kernel_state(None, None, hibernated=said)
            self.assertIsNone(self.k._core().told)
        self.k.set_kernel_state(None, None, hibernated=True)
        self.k._sync_core()
        self.assertEqual(self.core()["hibernate"], "used")

    def test_the_guardian_waits_to_be_in_the_set(self):
        self.k.sec.who = {(7, bpflsm.ROLE_GUARD, 70)}
        self.assertTrue(self.k._in_set(7, 70))
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            clock = [100.0]
            self.assertFalse(self.k._in_set(7, 71))
            clock[0] = 109.0
            self.assertFalse(self.k._in_set(7, 71))
            clock[0] = 111.0
            self.assertTrue(self.k._in_set(7, 71))
        self.k.sec.fds["l_core"] = None
        self.assertTrue(self.k._in_set(8, 1))
        self.k.sec = None
        self.assertTrue(self.k._in_set(8, 1))

    def test_what_is_said_of_an_attempt(self):
        a = {"sender": 9, "sig": cg.CORE_MARK, "n": 1, "target": cg.KCORE, "uid": 0, "comm": "x"}
        self.assertTrue(self.k._core_told(a, 7))
        self.assertFalse(self.k._core_told({**a, "sender": 7}, 7))
        self.assertFalse(self.k._core_told({**a, "sender": os.getpid()}, 7))
        wide = {**a, "target": cg.MODULE | cg.WIDE}
        self.assertTrue(self.k._core_told(wide, 7))
        self.k._core_seen = True
        self.assertFalse(self.k._core_told(wide, 7))
        self.assertTrue(self.k._core_told(a, 7))
        self.k._core().base = {"boxes": ["agente"]}
        for code in cg.OBSERVES:
            for box, passed, want in (("agente", True, False), ("otro", True, True), (None, True, True), ("agente", False, True)):
                bpf = {**a, "target": code | (cg.WIDE if passed else 0)}
                with mock.patch.object(cg, "box_of", lambda pid, box=box: box if pid == 9 else "?"):
                    self.assertIs(self.k._core_told(bpf, 7), want, (code, box, passed))
                self.assertEqual(bpf["box"], box)

    def told(self, target, exe=None, proc=None, **kw):
        a = {"sender": 9, "sig": cg.CORE_MARK, "n": 1, "target": target, "uid": 0, "comm": "x"}
        with mock.patch.object(cg, "asker", lambda a, *_: {"session": False, "exe": exe, **kw}), \
                mock.patch.object(rawdisk, "usual", lambda p: "python" not in p):
            return self.k._core_told(a, 7), a

    def test_what_goes_through_in_the_first_week(self):
        core = self.k._core()
        core.base = {"week": 0, "boxes": [], "modules": [], "services": []}
        core.flags = lambda: dict.fromkeys((cg.SWAP, cg.PROBE, cg.MODULE), S | O | cg.VOUCH)
        self.assertEqual(self.told(cg.SWAP | cg.WIDE, "/usr/sbin/a")[0], False)
        self.assertEqual(core.new["services"], {"swap /usr/sbin/a"})
        said, a = self.told(cg.SWAP | cg.WIDE, "/usr/bin/python3")
        self.assertEqual((said, a["left"]), (True, rawdisk.WEEK_S), "un guion: se dice cuánto le queda")
        self.there = ["hecho_aqui"]
        self.assertFalse(self.told(cg.MODULE | cg.WIDE, "/usr/sbin/a")[0])
        self.assertEqual(core.new["modules"], set(cg.foreign_modules()))

    def test_what_an_installation_does_is_said_at_its_end(self):
        core = self.k._core()
        core.base = {"week": rawdisk.WEEK_S, "boxes": [], "modules": [], "services": []}
        counted = []
        self.k._vouch().installs.count = counted.append
        for target in (cg.DISK, cg.MODULE):
            said, a = self.told(target | cg.WIDE | cg.IN_TX, "/usr/sbin/grub-probe", tx=True)
            self.assertFalse(said)
            self.assertIs(counted[-1], a)
        self.k._vouch().installs.refused = lambda pid: True
        said, a = self.told(cg.MODULE, "/usr/bin/kmod")
        self.assertEqual((said, a["unsigned"]), (True, True))

    def test_the_programs_of_a_package_that_changed(self):
        self.k._sync_core()
        core, n = self.k._core(), []
        with mock.patch.object(core, "prepare", lambda *a, **k: n.append(a)):
            self.k._sync_core()
            self.assertEqual(n, [])
            with mock.patch.object(core, "stale", lambda: True):
                self.k._sync_core()
        self.assertEqual(len(n), 1)

    def test_the_thread_of_the_packages(self):
        self.k._core().sec = None
        self.k._start_vouch()
        self.assertNotIn("vouch_thread", self.k.__dict__, "sin mapas, nada")
        self.k._core().sec, runs, ended = self.k.sec, [], threading.Event()
        self.k._vouch().run = lambda: (runs.append(1), ended.wait(20))
        self.k._start_vouch()
        self.k._start_vouch()
        self.assertEqual(runs, [1])
        ended.set()
        self.k.vouch_thread.join(20)
        self.k._start_vouch()
        self.k.vouch_thread.join(20)
        self.assertEqual(runs, [1, 1], "si terminó, otra vez")

    def test_whose_session_it_is(self):
        real = open
        for text, want in (("1000", {"session": True, "loginuid": 1000}), (str(0xFFFFFFFF), {"session": False}),
                           ("", {"session": None}), (None, {"session": None})):
            def fake(path, *a, text=text, **kw):
                if path != "/proc/9/loginuid":
                    return real(path, *a, **kw)
                if text is None:
                    raise FileNotFoundError(path)
                return io.StringIO(text)
            with mock.patch("builtins.open", fake):
                self.assertEqual(selfprotect._whose_login(9), want)

    def test_what_goes_with_an_attempt(self):
        k = self.k
        k.sg = k.mg = k.kc = None
        k._gates_that_left, k._who_tried = dict, lambda tried: []
        who = {"session": True, "loginuid": 1000}
        k.sec.lost = 0
        for sig, target, box, want in ((cg.CORE_MARK, cg.TRACE, "agente", {**who, "box": "agente"}),
                                       (cg.CORE_MARK, cg.TRACE, None, who), (cg.CORE_MARK, cg.KCORE, "agente", who),
                                       (255, 9, "agente", {})):
            k.sec.attempts = lambda sig=sig, target=target: [
                {"sender": 9, "sig": sig, "n": 1, "target": target, "uid": 0, "comm": "x"}]
            with mock.patch.object(selfprotect, "_whose_login", lambda pid: dict(who) if pid == 9 else {}), \
                    mock.patch.object(cg, "box_of", lambda pid, box=box: box):
                ev, = [e for e in k.poll() if e.get("sig") == sig]
            self.assertEqual({n: ev[n] for n in ("session", "loginuid", "box") if n in ev}, want, (sig, target, box))


class TheLock(unittest.TestCase):
    """kguard.set_lock y el programa de kshield: hibernar sin ventana, si este servidor puede."""

    def test_the_first_field(self):
        wrote = []
        k = kguard.KernelCover.__new__(kguard.KernelCover)
        k.lock_put, k.lock_fd = None, 5
        with mock.patch.object(bpflsm, "map_update", lambda fd, key, v: wrote.append(struct.unpack_from("<Q", v)[0])):
            for on, hibernates in ((True, False), (True, True), (False, True), (False, False)):
                k.set_lock(on, 0, None, 1, hibernates=hibernates)
        self.assertEqual(wrote, [1, 1 | kshield.LOCK_HIBERNATES, 0])


class WhatThePersonSees(unittest.TestCase):
    E = {"action": "self_denied", "sig": cg.CORE_MARK, "sender": 9, "comm": "dd", "exe": "/usr/bin/dd", "uid": 0, "n": 2}

    def find(self, **e):
        (f,), = (selfprotect.findings([{**self.E, **e}]),)
        return f

    def test_each_attempt(self):
        texts = set()
        for code in cg.NAMES:
            f = self.find(target=code, session=True)
            self.assertIn("el núcleo frenó a dd (pid 9, uid 0) cuando intentó", f["detail"])
            self.assertIn("sudo arx protect modules unlock --minutes 10", f["why"])
            self.assertEqual(f["sev"], "med" if code in (cg.SWAP, *cg.BOXED) else "high")
            self.assertEqual(f["kind"], "kernel_code_denied" if code in (cg.MODULE, cg.KEXEC, cg.CRASH) else
                             {cg.TRACE: "bpf_load", cg.DISK: "disk_read"}.get(code, "memory_access"))
            texts.add(f["detail"])
        self.assertEqual(len(texts), len(cg.NAMES))

    def test_what_arx_knows_of_the_package(self):
        for e, text in (({"unsigned": True}, "ningún repositorio de este servidor"), ({"checked": True}, "la próxima vez pasa")):
            for code in (cg.SWAP, cg.MODULE, cg.PROBE, cg.KCORE):
                f = self.find(target=code, session=False, **e)
                self.assertIn(text, f["why"], code)
                self.assertNotIn("sudo arx accept", f["why"])
        f = self.find(target=cg.SWAP | cg.WIDE, session=False, exe="/usr/bin/python3", left=2 * 86400 + 5)
        self.assertEqual(f["sev"], "med")
        self.assertIn("3 día", f["why"])

    def test_what_an_installation_did(self):
        e = {"action": "self_host_tx", "manager": "dpkg", "pid": 9, "packages": ["lvm2", "grub-pc"],
             "done": [["disk", "/usr/sbin/grub-probe", True], ["module", "/usr/bin/kmod", None]]}
        f, = selfprotect.findings([e])
        self.assertEqual((f["sev"], f["kind"]), ("info", "kernel_code_load"))
        for text in ("dpkg", "lvm2, grub-pc", "grub-probe", "kmod"):
            self.assertIn(text, f["detail"])
        f, = selfprotect.findings([{**e, "packages": [], "done": [["disk", "/usr/bin/python3", False], ["raro", 3], None]}])
        self.assertEqual(f["sev"], "med")
        self.assertIn("/usr/bin/python3", f["why"])
        self.assertEqual(selfprotect.findings([{"action": "self_host_step", "manager": "dpkg", "code": "disk"}]), [])

    def test_what_was_let_through(self):
        f = self.find(target=cg.MODULE | cg.WIDE)
        self.assertEqual((f["kind"], f["sev"]), ("kernel_code_load", "info"))
        self.assertNotEqual(f["fp_key"], self.find(target=cg.MODULE)["fp_key"])

    def test_an_account_that_does_not_administer(self):
        from arx.modules import privwatch, procid
        with mock.patch.object(privwatch, "_is_admin", lambda uid: {1000: True, 1001: False}.get(uid)), \
                mock.patch.object(procid, "package_state", lambda path: "intact"):    # no el bpftool de esta máquina
            for uid, crit in ((1000, False), (1001, True), (1002, False), (None, False)):
                for code in cg.NAMES:
                    f = self.find(target=code, session=True, loginuid=uid, exe="/usr/bin/bpftool")
                    self.assertEqual(f["sev"] == "crit", crit, (uid, code))
                    self.assertEqual(f["target"].get("session"), "nonadmin" if crit else None)
                    if code == cg.TRACE:                  # lo normal en quien administra no lo es en otra cuenta
                        self.assertEqual("bpftool" in f["why"], not crit)
            self.assertNotEqual(self.find(target=cg.TRACE, session=False, loginuid=1001)["sev"], "crit")
            self.assertEqual(self.find(target=cg.MODULE | cg.WIDE, session=True, loginuid=1001)["sev"], "info")

    def test_a_bpf_program(self):
        from arx.modules import procid
        why = "sudo arx protect modules unlock --minutes 10"
        with mock.patch.object(kshield, "_exempt_item", lambda e, cls, bit: {"item": (cls, bit)}), \
                mock.patch.object(procid, "package_state", lambda path: self.state):
            f = self.find(target=cg.TRACE, session=False)
            self.assertEqual((f["kind"], f["sev"], f["item"]), ("bpf_load", "high", ("service", kshield.X_BPFREAD)))
            self.assertIn("sudo arx accept", f["why"])
            unknown = self.find(target=cg.TRACE, session=None)
            self.assertNotIn("item", unknown)
            self.assertIn(why, unknown["why"])
            box = self.find(target=cg.TRACE, session=False, box="agente")
            self.assertEqual((box["sev"], box["target"]["container"], "item" in box), ("high", "agente", False))
            self.assertIn("en el contenedor agente", box["detail"])
            self.assertIn(why, box["why"])
            told = [self.find(target=cg.TRACE | cg.WIDE, session=False, **k) for k in ({"box": "agente"}, {"box": "otro"}, {})]
            self.assertEqual([(t["kind"], t["sev"]) for t in told], [("bpf_load", "med")] * 3)
            self.assertIn("en el contenedor agente", told[0]["detail"])
            self.assertIn("en otro directorio raíz", told[2]["detail"])
            self.assertEqual(len({x["fp_key"] for x in (f, box, *told)}), 5)
            for self.state, exe, sev in ((None, "/usr/sbin/bpftool", "info"), ("intact", "/usr/lib/systemd/systemd", "info"),
                                         ("modified", "/usr/sbin/bpftool", "med"), ("foreign", "/tmp/bpftool", "med"),
                                         ("foreign", "/usr/lib/systemd/systemd", "med"), ("intact", "/usr/bin/bpftrace", "med"),
                                         ("intact", None, "med")):
                self.assertEqual(self.find(target=cg.TRACE, session=True, exe=exe)["sev"], sev, (self.state, exe))

    def test_a_probe(self):
        with mock.patch.object(kshield, "_exempt_item", lambda e, cls, bit: {"item": (cls, bit)}):
            f = self.find(target=cg.PROBE, session=False)
            self.assertEqual((f["kind"], f["sev"], f["item"]), ("memory_access", "high", ("service", kshield.X_BPFREAD)))
            self.assertIn("poner una sonda (kprobe o uprobe)", f["detail"])
            box = self.find(target=cg.PROBE, session=False, box="agente")
            told = self.find(target=cg.PROBE | cg.WIDE, session=False, box="agente")
            self.assertEqual((box["sev"], told["sev"], told["kind"]), ("high", "med", "memory_access"))
            self.assertIn("en el contenedor agente, le pidió al núcleo poner una sonda", told["detail"])
            bpf = [self.find(target=cg.TRACE | wide, session=False, box="agente") for wide in (0, cg.WIDE)]
            self.assertEqual(len({x["fp_key"] for x in (f, box, told, *bpf)}), 5)
            self.assertEqual(self.find(target=cg.PROBE, session=True, exe="/usr/lib/systemd/systemd")["sev"], "med")

    def test_a_service_that_reads_the_swap_can_be_accepted(self):
        item = {"kernel_exempt": ["/usr/bin/dd", kshield.X_SWAP]}
        with mock.patch.object(kshield, "_exempt_item", lambda e, cls, bit: item if (cls, bit) == ("service", kshield.X_SWAP)
                               else {}):
            self.assertEqual(self.find(target=cg.SWAP, session=False).get("kernel_exempt"), item["kernel_exempt"])
            for other in ({"target": cg.SWAP, "session": True}, {"target": cg.SWAP, "session": None},
                          {"target": cg.KCORE, "session": False}):
                self.assertNotIn("kernel_exempt", self.find(**other), other)

    def test_what_entered_in_the_base(self):
        for later, sev in ((False, "info"), (True, "med")):
            f, = selfprotect.findings([{"action": "self_host_core", "added": {"modules": ["zfs"], "hibernate": "used"},
                                        "later": later}])
            self.assertEqual(f["sev"], sev)
            self.assertIn("zfs", f["detail"])
            self.assertIn("hibernación", f["detail"])
        f, = selfprotect.findings([{"action": "self_host_core", "added": {"loaders": ["/usr/bin/falco"], "boxes": ["agente"]}}])
        self.assertIn("falco, el contenedor agente", f["detail"])
        yes, = selfprotect.findings([{"action": "self_hibernate", "allow": True, "account": "ana", "at": 5}])
        no, = selfprotect.findings([{"action": "self_hibernate", "allow": False, "account": "ana", "at": 6}])
        self.assertIn("ana", yes["detail"])
        self.assertNotEqual(yes["detail"], no["detail"])

    def test_the_status(self):
        self.assertEqual(cg.status_lines(None), [])
        self.assertEqual(cg.status_lines({"coreguard": {"on": False, "rules": {}, "base": None, "missing": []}}), [])
        got = {"on": True, "rules": {"kcore": 3}, "base": {"modules": ["zfs"], "hibernate": ""}, "missing": ["swap"], "ask": True}
        lines = cg.status_lines({"coreguard": got})
        self.assertEqual(len(lines), 4)
        self.assertIn("zfs", lines[1])
        self.assertIn("sudo arx protect hibernate allow", lines[2])
        self.assertIn("file_open", lines[3])
        self.assertEqual(len(cg.status_lines({"coreguard": {**got, "base": None, "missing": [], "ask": False}})), 1)
        self.assertEqual(cg.problems({"coreguard": {**got, "missing": [], "units": True}}), [])
        (hook, why), = cg.problems({"coreguard": {**got, "missing": [], "units": False}})
        self.assertEqual(hook, "bpf")
        self.assertIn("su propia unidad", why)

    def test_doctor(self):
        st = {"procguard": {"loaded": [], "missing": {}}, "coreguard": {"on": True, "missing": ["kload"]}}
        with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: st), \
                mock.patch.object(procguard, "problems", lambda st: []):
            got = doctor.check_process_guard({})
            self.assertEqual(got["status"], doctor.WARN)
            self.assertIn("kernel_load_data", got["detail"])
            st["coreguard"]["missing"] = []
            self.assertEqual(doctor.check_process_guard({})["status"], doctor.OK)

    def command(self, allow, reply):
        out, sent = io.StringIO(), []
        creds = types.SimpleNamespace(gate={"grant": "g"})
        with contextlib.redirect_stdout(out), mock.patch.object(accounts, "authorize_creds", lambda perm, op: creds if (
                perm, op) == ("configure", f"protect hibernate {'allow' if allow else 'ask'}") else None), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: sent.append(req) or reply):
            rc = selfprotect.run(types.SimpleNamespace(protect_cmd="hibernate", value="allow" if allow else "ask"))
        return rc, out.getvalue(), sent

    def test_the_command(self):
        for allow in (True, False):
            rc, out, sent = self.command(allow, {"ok": True})
            self.assertEqual((rc, sent), (0, [{"op": "hibernate", "allow": allow, "grant": "g"}]))
            self.assertIn("✓", out)
        for reply in (None, {"ok": False, "why": "wait"}, {"ok": False, "why": "grant"}):
            rc, out, _sent = self.command(True, reply)
            self.assertEqual(rc, 1)
            self.assertNotIn("✓", out)


class InSetup(unittest.TestCase):
    def ask(self, cfg=None, laptop=True, can=True, answers=None, typed="s"):
        asked = []

        def answer(prompt, default=None, key=None):
            asked.append(key)
            return typed
        with mock.patch.object(cg, "laptop", lambda: laptop), mock.patch.object(cg, "can_hibernate", lambda: can), \
                mock.patch.object(setup, "_ANSWERS", answers), mock.patch.object(setup, "_ask", answer), \
                contextlib.redirect_stdout(io.StringIO()):
            got = setup._hibernate_step(cfg or {})
        self.assertEqual(bool(asked), got is not None)
        return got

    def test_only_a_laptop_that_can_and_once(self):
        self.assertEqual(self.ask(), "allow")
        self.assertEqual(self.ask(typed="n"), "ask")
        for k in ({"laptop": False}, {"can": False}, {"cfg": {"kernel": {"hibernate": "ask"}}},
                  {"cfg": {"kernel": {"hibernate": "allow"}}}, {"laptop": False, "answers": {}}):
            self.assertIsNone(self.ask(**k), k)
        self.assertEqual(self.ask(laptop=False, answers={"hibernate": True}), "allow")


class TheWeekKeeps(unittest.TestCase):
    def test_what_was_there_first(self):
        self.assertEqual(cg._grown(["x", "z"], ["a", "b", "x"], 3), ["a", "x", "z"])
        self.assertEqual(cg._grown(["x", "z"], ["a"], 1), ["x", "z"])
        self.assertEqual(cg._grown([], [], 3), [])


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · sysctlguard: el programa de sysctl de Arx en la raíz de cgroup2. Qué valores admite cada una de sus claves,
quién cambia los programas de sysctl de los cgroups (sec_bpf_program), y cómo lo pone, lo sigue y lo deja el gate.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _bpfvm import CTX, TASK, VM, HashMap  # noqa: E402

from arx import obstime  # noqa: E402
from arx.modules import bpflsm, kbrake, doctor, ftguard, gate, procsys, selfprotect, sysctlguard  # noqa: E402

FTRACE, JIT, SYSRQ = b"kernel/ftrace_enabled", b"net/core/bpf_jit_enable", b"kernel/sysrq"
OFF = {"tgid": 0x500, "comm": 0x700}
TRIES, OCCUPIED, KNOBS, WHO, JUDGED = 5, 6, 7, 8, 9
NOW = 10 ** 9


def knob(n: int, size: int = 4) -> bytes:
    return struct.pack("<I", n).ljust(size, b"\0")


class Program(unittest.TestCase):
    """El programa, instrucción a instrucción."""

    def setUp(self):
        self.code = sysctlguard.program(OFF, {"tries": TRIES, "occupied": OCCUPIED, "knobs": KNOBS})

    def ask(self, name, value=b"", write=1, base=176, until=0, vacant=False, tries=None):
        """1 si pasa, 0 si no. `base` None: sin entrada en `knobs`."""
        self.tries = HashMap(4, 48) if tries is None else tries
        self.vm = VM({TRIES: self.tries, OCCUPIED: HashMap(4, 4, {} if vacant else {bytes(4): b"\6\0\0\0"}),
                      KNOBS: HashMap(4, 16, {} if base is None else {bytes(4): struct.pack("<IIQ", base, 0, until)})},
                     name=name, value=value, now=NOW)
        self.vm.put(CTX, struct.pack("<II", write, 0))
        self.vm.put(TASK + OFF["tgid"], struct.pack("<I", 777))
        self.vm.put(TASK + OFF["comm"], b"sysctl\0")
        return self.vm.run(self.code)

    def test_the_switches_take_only_their_values(self):
        for name, ok in ((FTRACE, (b"1",)), (JIT, (b"1", b"2"))):
            for v in (b"0", b"1", b"2", b"3", b"", b" 1", b"1 0", b"10", b"01", b"00000000000001", b"-1", b"+1", b"1\n1"):
                for text in (v, v + b"\n"):
                    self.assertEqual(self.ask(name, text), int(v in ok), (name, text))

    def test_a_window_does_not_change_them(self):
        for name in (FTRACE, JIT):
            self.assertEqual(self.ask(name, b"0\n", until=NOW * 99), 0)
            self.assertEqual(self.ask(name, b"1\n", until=NOW * 99), 1)

    def test_every_other_key_and_every_read_goes_on(self):
        for name in (b"kernel/pid_max", FTRACE + b"2", FTRACE[:-1], JIT[:-1], JIT + b"_and_longer_than_the_buffer",
                     b"net/core/bpf_jit_harden", b"kernel/sysrq2", b"kernel/sysr", b"net/ipv4/conf/" + b"a" * 60):
            self.assertEqual(self.ask(name, b"0\n"), 1, name)
        for name in (FTRACE, JIT, SYSRQ):
            self.assertEqual(self.ask(name, b"", write=0), 1)

    def test_a_vacant_set_lets_everything_go(self):
        for name, v in ((FTRACE, b"0"), (JIT, b"0"), (SYSRQ, b"1")):
            self.assertEqual(self.ask(name, v, base=0, vacant=True), 1)

    def test_sysrq_only_loses_functions(self):
        def reference(text, base):
            s = text[:-1] if text.endswith(b"\n") else text
            if not (1 <= len(s) <= 3 and s.isdigit()) or (len(s) > 1 and s[:1] == b"0"):
                return 0
            v = 0x1FF if int(s) == 1 else int(s)
            return int(not v & ~base)
        for base in (0, 16, 176, 438, 0x1FF):
            for n in range(1000):
                for text in (b"%d" % n, b"%d\n" % n):
                    self.assertEqual(self.ask(SYSRQ, text, base=base), reference(text, base), (text, base))
            for text in (b"", b"\n", b" 1", b"0x1", b"+1", b"-1", b"1 ", b"1\n1", b"1000", b"1000\n", b"16 1", b"\t1",
                         b"00", b"01", b"017", b"020", b"4294967297"):
                self.assertEqual(self.ask(SYSRQ, text, base=base), 0, (text, base))

    def test_sysrq_with_a_window_takes_any_value(self):
        for text in (b"1", b"438\n", b"0x1ff", b"017"):
            self.assertEqual(self.ask(SYSRQ, text, base=0, until=NOW + 1), 1, text)
            self.assertEqual(self.ask(SYSRQ, text, base=0, until=NOW), 0, text)

    def test_sysrq_without_a_base_goes_on(self):
        self.assertEqual(self.ask(SYSRQ, b"1", base=None), 1)

    def test_what_it_stops_is_noted_with_who_and_which(self):
        for i, (name, mark) in enumerate(((FTRACE, 245), (JIT, 245), (SYSRQ, 244))):
            tries = HashMap(4, 48)
            self.assertEqual(self.ask(name, b"511" if name == SYSRQ else b"0", tries=tries), 0)
            self.assertEqual(list(tries.items), [bpflsm.try_key(777, mark)])
            v = tries.items[bpflsm.try_key(777, mark)]
            self.assertEqual(struct.unpack_from("<QQQ", v), (1, mark, i))
            self.assertEqual(v[32:38], b"sysctl")
            self.assertEqual(self.ask(name, b"511" if name == SYSRQ else b"0", tries=tries), 0)
            got = self.vm.items(TRIES)[bpflsm.try_key(777, mark)]
            self.assertEqual((struct.unpack_from("<QQQ", got), got[32:38]), ((2, mark, i), b"sysctl"))

    def test_it_uses_only_what_every_kernel_gives_this_type(self):
        self.ask(FTRACE, b"0")
        self.assertLessEqual(set(self.vm.calls), {1, 2, 5, 15, 35, 101, 103, 113})


class WhoChangesThem(unittest.TestCase):
    """sec_bpf_program: BPF_PROG_ATTACH, BPF_PROG_DETACH y BPF_LINK_CREATE de un programa de sysctl."""
    OFF = {"tgid": 8, "group_leader": 72, "start": 80}

    def ask(self, cmd, kind=18, who=None, vacant=False, pid=5, high=0, open_=None, knobs=True):
        """`open_`: lo que dice `knobs` de poner otros; None, nada. `knobs` False: un conjunto sin ese mapa."""
        maps = {OCCUPIED: HashMap(4, 4, {} if vacant else {bytes(4): b"\6\0\0\0"}), TRIES: HashMap(4, 48),
                WHO: HashMap(16, 4, {bpflsm.who_key(*who): b"\1\0\0\0"} if who else {}),
                KNOBS: HashMap(4, 16, {} if open_ is None else {knob(bpflsm.KNOB_OPEN_TO_ALL): knob(open_, 16)})}
        self.vm = vm = VM(maps, pid=pid)
        vm.put(CTX, struct.pack("<QQQ", cmd | high, 0x30000, 128))
        vm.put(0x30000, struct.pack("<IIII", 3, 4, kind, 2))
        for at, v in ((TASK + 72, 0x50000), (0x50000 + 80, 123 * bpflsm.NSEC_PER_TICK)):
            vm.put(at, struct.pack("<Q", v))
        return vm.run(bpflsm.sec_bpf_program(self.OFF, {"occupied": OCCUPIED, "who": WHO, "tries": TRIES,
                                                        **({"knobs": KNOBS} if knobs else {})}))

    def test_only_the_registered_gate(self):
        gate_ = (5, bpflsm.ROLE_GATE, 123)
        for cmd in (8, 9, 28):
            self.assertEqual(self.ask(cmd, who=gate_), 0)
            self.assertEqual(self.ask(cmd, vacant=True), 0)
            for who in (None, (5, bpflsm.ROLE_GUARD, 123), (5, bpflsm.ROLE_RELAY, 123), (5, bpflsm.ROLE_GATE, 122),
                        (6, bpflsm.ROLE_GATE, 123)):
                self.assertEqual(self.ask(cmd, who=who), -1, (cmd, who))

    def test_once_the_gate_says_so_anyone_puts_one_and_only_the_gate_takes_it_out(self):
        for who in (None, (5, bpflsm.ROLE_GUARD, 123)):
            for cmd, want in ((8, 0), (28, 0), (9, -1)):
                self.assertEqual(self.ask(cmd, who=who, open_=1), want, cmd)
                self.assertEqual(self.ask(cmd, who=who, open_=0), -1, cmd)
                self.assertEqual(self.ask(cmd, who=who, open_=1, knobs=False), -1, cmd)

    def test_the_rest_of_bpf_is_not_looked_at(self):
        for cmd in (0, 1, 2, 5, 6, 7, 13, 16, 17, 30, 34):
            self.assertEqual(self.ask(cmd), 0)
        for kind in (0, 6, 17, 19, 27):
            for cmd in (8, 9, 28):
                self.assertEqual(self.ask(cmd, kind=kind), 0)

    def test_the_command_is_its_32_bits(self):
        self.assertEqual(self.ask(8, high=0x7 << 32), -1)

    def test_it_is_noted(self):
        self.ask(9)
        (k, v), = self.vm.items(TRIES).items()
        self.assertEqual((k, struct.unpack_from("<QQQ", v)), (bpflsm.try_key(5, 241), (1, 241, 9)))


class WhatTheyDo(unittest.TestCase):
    """sec_prog_program: qué hace un programa de sysctl, en sus instrucciones, y quién puede tenerlo."""
    OFF = {**WhoChangesThem.OFF, "p_type": 4, "p_len": 8, "p_aux": 0x20, "p_insns": 0x48, "a_id": 0x10, "a_dst": 0x40}
    PROG, AUX, SET, GET, LAST = 0x100000, 0x200000, 0x3E5A0, 0x3E4F0, -0x3E5A0 & 0xFFFFFFFF
    GATE = (5, bpflsm.ROLE_GATE, 123)
    LOOKS = (bpflsm.mov_imm(0, 1), bpflsm.call(GET), bpflsm.call(-SET), bpflsm.insn(0x85, 0, 1, 0, 3),
             sysctlguard._imm64(1, SET), bpflsm.mov_imm(0, SET), bpflsm.exit_())

    def ask(self, code, kind=23, who=None, vacant=False, number=SET, dst=0, unreadable=None):
        insns = b"".join(code)
        maps = {OCCUPIED: HashMap(4, 4, {} if vacant else {bytes(4): b"\6\0\0\0"}), TRIES: HashMap(4, 48),
                WHO: HashMap(16, 4, {bpflsm.who_key(*who): b"\1\0\0\0"} if who else {}), JUDGED: HashMap(4, 16),
                KNOBS: HashMap(4, 16, {} if number is None else {knob(bpflsm.KNOB_NEW_VALUE): knob(number, 16)})}
        self.vm = vm = VM(maps, pid=5)
        vm.put(CTX, struct.pack("<Q", self.PROG))
        vm.put(self.PROG + 4, struct.pack("<II", kind, len(insns) // 8))
        vm.put(self.PROG + 0x20, struct.pack("<Q", self.AUX))
        vm.put(self.PROG + 0x48, insns)
        vm.put(self.AUX + 0x10, struct.pack("<I", 77))
        vm.put(self.AUX + 0x40, struct.pack("<I", dst))
        for at, v in ((TASK + 72, 0x50000), (0x50000 + 80, 123 * bpflsm.NSEC_PER_TICK)):
            vm.put(at, struct.pack("<Q", v))
        if unreadable is not None:
            vm.unreadable.add(self.PROG + 0x48 + 8 * unreadable)
        return vm.run(bpflsm.sec_prog_program(self.OFF, {"occupied": OCCUPIED, "who": WHO, "tries": TRIES, "knobs": KNOBS,
                                                         "judged": JUDGED}), limit=200000)

    def judged(self):
        return struct.unpack("<IIII", self.vm.maps[JUDGED].items[bytes(4)])

    def test_one_that_only_looks_is_anyones(self):
        self.assertEqual(self.ask(self.LOOKS), 0)
        self.assertEqual((self.vm.items(TRIES), self.vm.maps[JUDGED].items), ({}, {}))
        for src in (1, 2):                                       # una función del propio programa o un kfunc: su número es otro
            self.assertEqual(self.ask([bpflsm.insn(0x85, 0, src, 0, self.SET), *self.LOOKS], who=self.GATE), 0)
            self.assertEqual(self.judged(), (self.LAST, 0, 77, 0))

    def test_one_that_changes_what_is_written_is_only_the_gates(self):
        for at in range(len(self.LOOKS)):
            code = [*self.LOOKS[:at], bpflsm.call(self.SET), *self.LOOKS[at:]]
            self.assertEqual(self.ask(code), -1, at)
            (k, v), = self.vm.items(TRIES).items()
            self.assertEqual((k, struct.unpack_from("<QQQ", v)), (bpflsm.try_key(5, 241), (1, 241, 104)))
            for who in ((5, bpflsm.ROLE_GUARD, 122), (5, bpflsm.ROLE_WATCH, 123), (5, bpflsm.ROLE_GATE, 122)):
                self.assertEqual(self.ask(code, who=who), -1)
            self.assertEqual(self.ask(code, who=self.GATE), 0)
            self.assertEqual(self.judged()[1:3], (1, 77))
            self.assertEqual(self.ask(code, vacant=True), 0)

    def test_one_whose_end_it_does_not_see_counts_as_changing(self):
        self.assertEqual(self.ask([*self.LOOKS, bpflsm.insn(0xF5)]), -1)                         # salta a otro programa
        self.assertEqual(self.ask(self.LOOKS, unreadable=3), -1)
        fill = [bpflsm.mov_imm(0, 1)]
        self.assertEqual(self.ask(fill * bpflsm.JUDGE_MAX), 0)
        self.assertEqual(self.ask(fill * (bpflsm.JUDGE_MAX - 1) + [bpflsm.call(self.SET)]), -1)
        self.assertEqual(self.ask(fill * (bpflsm.JUDGE_MAX + 1)), -1)

    def test_without_the_number_of_that_call_all_count_as_changing(self):
        self.assertEqual(self.ask(self.LOOKS, number=None), -1)
        self.assertEqual(self.ask(self.LOOKS, number=None, who=self.GATE), 0)
        self.assertEqual(self.judged(), (self.LAST, 1, 77, 0))

    def test_the_guardian_opens_any_of_them_and_leaves_no_answer(self):
        """Repasa todos los del servidor, también antes de que el gate apunte el número de esa llamada."""
        guard = (5, bpflsm.ROLE_GUARD, 123)
        for code, number in ((self.LOOKS, None), ([*self.LOOKS, bpflsm.call(self.SET)], self.SET)):
            self.assertEqual(self.ask(code, who=guard, number=number), 0)
            self.assertEqual((self.vm.items(TRIES), self.vm.maps[JUDGED].items), ({}, {}))

    def test_the_gate_reads_what_it_does(self):
        self.assertEqual(self.ask(self.LOOKS, who=self.GATE), 0)
        self.assertEqual(self.judged(), (self.LAST, 0, 77, 0))
        self.assertEqual(self.ask([*self.LOOKS, bpflsm.call(self.SET)], who=self.GATE, number=None), 0)
        self.assertEqual(self.judged(), (self.SET, 1, 77, 0))
        self.assertEqual(self.ask([bpflsm.mov_imm(0, 1), bpflsm.exit_()], who=self.GATE), 0)
        self.assertEqual(self.judged(), (0, 0, 77, 0), "sin ninguna llamada, ninguna")

    def test_the_reference_calls_only_that(self):
        code = sysctlguard.reference()
        calls = [struct.unpack_from("<i", code, i + 4)[0] for i in range(0, len(code), 8) if code[i] == 0x85]
        self.assertEqual(calls, [104])

    def test_one_that_stands_in_for_a_function_of_a_sysctl_program_counts_as_changing(self):
        self.assertEqual(self.ask(self.LOOKS, kind=28, dst=23), -1)
        self.assertEqual(self.ask(self.LOOKS, kind=28, dst=23, who=self.GATE), 0)
        self.assertEqual(self.judged()[1:3], (1, 77))
        self.assertEqual(self.ask(self.LOOKS, kind=28, dst=6), 0)

    def test_the_other_types_are_not_looked_at(self):
        for kind in (1, 6, 8, 22, 24, 26, 29):
            self.assertEqual(self.ask([bpflsm.call(self.SET)], kind=kind), 0)
            self.assertEqual(self.vm.calls, [])

    def test_a_set_without_those_maps_lets_them_go(self):
        code = bpflsm.sec_prog_program(self.OFF, {"occupied": OCCUPIED, "who": WHO, "tries": TRIES})
        self.assertEqual(VM({}).run(code), 0)


class WhoOpensThem(unittest.TestCase):
    """bpflsm.sec_switch_program: donde el programa de sysctl no está puesto."""
    OFF = {"tgid": 0x10, "group_leader": 0x18, "start": 0x28, "f_mode": 0x08, "f_inode": 0x20, "i_sb": 0x28, "s_magic": 0x60,
           "sysctl_entry": -0x40, "procname": 0x10}
    FILE, INODE, SB, TABLE, TEXT = (0x100000 * i for i in range(2, 7))

    def ask(self, name=b"ftrace_enabled", knob=1, mode=2, magic=0x9FA0, role=None, vacant=False, pid=900, maps=()):
        self.tries = HashMap(4, 48)
        who = {} if role is None else {bpflsm.who_key(pid, role, 70): b"\1\0\0\0"}
        self.vm = VM({TRIES: self.tries, OCCUPIED: HashMap(4, 4, {} if vacant else {bytes(4): b"\6\0\0\0"}),
                      WHO: HashMap(16, 4, who),
                      KNOBS: HashMap(4, 16, {} if knob is None else {b"\1\0\0\0": struct.pack("<IIQ", knob, 0, 0)})}, pid=pid)
        o, put = self.OFF, self.vm.put
        put(CTX, struct.pack("<Q", self.FILE))
        put(self.FILE + o["f_mode"], struct.pack("<I", mode))
        put(self.FILE + o["f_inode"], struct.pack("<Q", self.INODE))
        put(self.INODE + o["i_sb"], struct.pack("<Q", self.SB))
        put(self.SB + o["s_magic"], struct.pack("<Q", magic))
        put(self.INODE + o["sysctl_entry"], struct.pack("<Q", self.TABLE if name is not None else 0))
        put(self.TABLE + o["procname"], struct.pack("<Q", self.TEXT))
        put(self.TEXT, (name or b"") + b"\0lo que siga")
        put(TASK + o["tgid"], struct.pack("<I", pid))
        put(TASK + o["group_leader"], struct.pack("<Q", TASK))
        put(TASK + o["start"], struct.pack("<Q", 70 * bpflsm.NSEC_PER_TICK))
        m = {"tries": TRIES, "occupied": OCCUPIED, "knobs": KNOBS, "who": WHO}
        got = self.vm.run(bpflsm.sec_switch_program(o, {k: v for k, v in m.items() if k not in maps}))
        return got, [struct.unpack_from("<QQQ", v)[1:] for v in self.vm.items(TRIES).values()]

    def test_only_the_gate(self):
        for i, name in enumerate((b"ftrace_enabled", b"bpf_jit_enable")):
            for mode in (2, 3):
                self.assertEqual(self.ask(name, mode=mode),
                                 (-errno.EPERM, [(bpflsm.SWITCH_MARK, sysctlguard.OPENED + i)]))
            for role in (bpflsm.ROLE_GUARD, bpflsm.ROLE_RELAY):
                self.assertEqual(self.ask(name, role=role)[0], -errno.EPERM)
            self.assertEqual(self.ask(name, role=bpflsm.ROLE_GATE), (0, []))
            self.assertEqual(self.ask(name, pid=1)[0], -errno.EPERM)

    def test_everything_else(self):
        for kw in ({"mode": 1}, {"magic": 0x62656572}, {"name": None}, {"name": b"ftrace_enabled2"}, {"name": b"ftrace_enable"},
                   {"name": b"pid_max"}, {"name": b"bpf_jit_harden"}, {"vacant": True}):
            self.assertEqual(self.ask(**kw), (0, []), kw)

    def test_with_the_sysctl_program_in_place_it_decides(self):
        self.assertEqual(self.ask(knob=0), (0, []))
        self.assertEqual(self.ask(knob=None), (0, []))
        self.assertEqual(self.ask(maps=("knobs",)), (0, []))

    def test_each_key_is_one_of_the_switches(self):
        self.assertEqual({k.rsplit("/", 1)[1] for k in ftguard.SWITCHES}, {"ftrace_enabled", "bpf_jit_enable"})

    @mock.patch.object(kbrake, "func_params", lambda btf, func: ["idmap", "dentry", "iattr"])
    def test_a_kernel_without_those_fields_does_without_it(self):
        class Btf:
            KIND_FUNC = bpflsm.BTF.KIND_FUNC

            def __init__(self, gone=()):
                self.gone = gone

            def find(self, kind, name):
                return 7

            def member(self, struct_name, field):
                return None if (struct_name, field) in self.gone else 0x40 if field == "vfs_inode" else 8
        off = bpflsm.sec_offsets(Btf())
        self.assertEqual((off["switch"], off["sysctl_entry"]), (7, 8 - 0x40))
        for gone in (("proc_inode", "sysctl_entry"), ("proc_inode", "vfs_inode"), ("ctl_table", "procname"),
                     ("super_block", "s_magic"), ("file", "f_mode")):
            off = bpflsm.sec_offsets(Btf({gone}))
            self.assertIsNotNone(off, gone)
            self.assertIsNone(off["switch"], gone)


class Kernel:
    """Los programas de sysctl de los cgroups, los mapas y bpffs, de mentira."""
    NUMBER = 0x3E5A0                              # lo que lleva en él la llamada a bpf_sysctl_set_new_value

    def __init__(self):
        self.next_fd, self.next_id = 100, 1000
        self.progs: dict[int, dict] = {}          # id → {name, tag, uid, maps}
        self.fds: dict[int, int] = {}             # descriptor → id del programa
        self.maps: dict[int, dict] = {}
        self.at: dict[int, list[int]] = {1: []}   # cgroup (su descriptor) → ids en orden
        self.flags: dict[int, int] = {}
        self.links: set[int] = set()              # los que van por enlace
        self.pins: dict[str, int] = {}
        self.map_pins: dict[str, int] = {}          # mapa fijado → su descriptor
        self.closed: list[int] = []
        self.deny: dict[str, int] = {}
        self.keys = {"kernel/sysrq": "176", FTRACE.decode(): "1", JIT.decode(): "1"}
        self.blocks: dict[str, int] = {}          # clave → id del programa que no la deja escribir
        self.log: list[tuple] = []
        self.set = None                           # el conjunto del gate (sec_prog_program mira lo que pide)

    def fd(self) -> int:
        self.next_fd += 1
        return self.next_fd

    def prog(self, name="ajeno", tag="ff", uid=0, maps=None, changes=False, kind=23) -> int:
        self.next_id += 1
        self.progs[self.next_id] = {"id": self.next_id, "name": name, "tag": tag, "uid": uid, "maps": maps, "type": kind,
                                    "changes": changes}
        return self.next_id

    def prog_load(self, code, btf_id, name, **kw):
        """El de `sysctlguard.reference`: nadie más lo tiene, así que no sale entre los del núcleo (id con signo menos)."""
        self._may("reference")
        assert (code, kw) == (sysctlguard.reference(), {"prog_type": 23, "attach_type": 18})
        fd, i = self.fd(), self.prog(name.decode(), changes=True)
        self.judge(i)
        self.progs[-i] = self.progs.pop(i)
        self.fds[fd] = -i
        return fd, ""

    def judge(self, i):
        """Lo que sec_prog_program deja en `judged` cuando el gate pide ese programa."""
        s = self.set.fds if self.set is not None else {}
        if self.progs[i]["type"] != 23 or s.get("l_prog") is None or s.get("judged") is None:
            return
        changes, known = self.progs[i]["changes"], any(self.maps[s["knobs"]].get(knob(bpflsm.KNOB_NEW_VALUE), b"")[:4])
        self.maps[s["judged"]][bytes(4)] = struct.pack("<IIII", self.NUMBER if changes else 0x111, int(changes or not known),
                                                       abs(i), 0)

    def all_progs(self):
        return [i for i in self.progs if i > 0]

    def _may(self, what):
        if self.deny.get(what):
            raise bpflsm.BpfError(self.deny[what], what)

    def load(self, off, maps):
        self._may("load")
        fd = self.fd()
        self.fds[fd] = self.prog("arx_sysctl", "aa", maps=dict(maps))
        return fd

    def attach(self, cg, fd, flags=2):
        self._may("attach")
        here = self.at.setdefault(cg, [])
        if here and not self.flags.get(cg, 2) & 2:
            raise bpflsm.BpfError(errno.EPERM, "exclusive")
        self.flags[cg] = flags
        assert self.fds[fd] not in here
        here.append(self.fds[fd])
        self.log.append(("attach", self.fds[fd]))

    def detach(self, cg, fd):
        self._may("detach")
        if self.fds[fd] not in self.at.get(cg, []) or self.fds[fd] in self.links:
            raise bpflsm.BpfError(errno.ENOENT, "detach")
        self.at[cg].remove(self.fds[fd])
        self.log.append(("detach", self.fds[fd]))

    def attached(self, cg):
        self._may("query")
        return (self.flags.get(cg, 2) if self.at.get(cg) else 0), list(self.at.get(cg, []))

    def prog_fd(self, i):
        if -i in self.progs:                 # el de `reference`, que sigue abierto
            self.fds[fd := self.fd()] = -i
            self.judge(-i)
            return fd
        if i not in self.progs:
            raise bpflsm.BpfError(errno.ENOENT, "prog")
        fd = self.fd()
        self.fds[fd] = i
        self.judge(i)
        return fd

    def link_of(self, i):
        if i not in self.links:
            return None
        fd = self.fd()
        self.fds[fd] = -i
        return fd

    def sys(self, cmd, attr):
        assert cmd == sysctlguard.BPF_LINK_DETACH
        i = -self.fds[struct.unpack_from("<I", attr, 0)[0]]
        for ids in self.at.values():
            if i in ids:
                ids.remove(i)
        self.log.append(("detach", i))
        return 0

    def describe(self, fd):
        return {k: v for k, v in self.progs[self.fds[fd]].items() if k not in ("maps", "changes")}

    def map_create(self, key, value, n, name, kind=1, flags=0):
        self._may("map")
        fd = self.fd()
        self.maps[fd] = {}
        return fd

    def map_update(self, fd, k, v):
        self.maps[fd][k] = v

    def map_delete(self, fd, k):
        return self.maps[fd].pop(k, None) is not None

    def elem(self, cmd, fd, k, v=None, flags=0):
        if k not in self.maps[fd]:
            raise bpflsm.BpfError(errno.ENOENT, "elem")
        return self.maps[fd][k]

    def replace_pin(self, fd, path):
        self._may("pin")
        self.pins[path] = self.fds[fd]

    def obj_get(self, path, flags=0):
        if path in self.map_pins:
            return self.map_pins[path]
        if path not in self.pins:
            raise bpflsm.BpfError(errno.ENOENT, path)
        return self.prog_fd(self.pins[path])

    def write(self, key, value):
        ids = [i for v in self.at.values() for i in v]
        if self.blocks.get(key) in ids:
            return procsys.Wrote(self.keys[key] == value, self.keys[key], "refused")
        self.keys[key] = value
        return procsys.Wrote(True, value)


class Fake(unittest.TestCase):
    """Un SysctlGuard sobre el núcleo de mentira."""

    def setUp(self):
        self.k = k = Kernel()
        self.clock = 1000.0
        self.root = types.SimpleNamespace(fd=1, _dir=lambda rel: self.dirs[rel])
        self.dirs = {"": 1}
        self.sets: dict[str, bool] = {}             # conjunto → ¿ocupado?
        for obj, name, new in (
                *((sysctlguard, n, getattr(k, n)) for n in ("load", "attach", "detach", "attached", "prog_fd", "link_of",
                                                            "describe", "all_progs")),
                *((bpflsm, n, getattr(k, n)) for n in ("map_create", "map_update", "map_delete", "replace_pin", "obj_get")),
                (bpflsm, "prog_load", k.prog_load), (bpflsm, "_elem", k.elem), (bpflsm, "_sys", k.sys), (bpflsm, "_close_quiet", k.closed.append),
                (bpflsm, "seed_tries", lambda fd: True), (bpflsm, "drain_tries", self._drain),
                (bpflsm, "map_items", lambda fd, *a: dict(k.maps[fd])),
                (bpflsm, "timens_monotonic_offset_ns", lambda *a: 0),
                (bpflsm, "secret_sets", lambda root=None: sorted(self.sets)),
                (selfprotect, "_set_occupied", lambda p: self.sets[p]),
                (sysctlguard, "offsets", lambda *a: OFF),
                (sysctlguard, "cgroup_chain", lambda proc="/proc": sorted(self.dirs, reverse=True)),
                (procsys, "read", lambda key: k.keys.get(key)), (procsys, "write", k.write),
                (sysctlguard.time, "monotonic", lambda: self.clock),
                (sysctlguard.time, "monotonic_ns", lambda: int(self.clock * 1e9))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(ftguard.set_unblock, None)
        self.addCleanup(ftguard._failed.clear)
        self.addCleanup(ftguard._log.clear)
        self.tried: list = []
        self.g = sysctlguard.SysctlGuard(root=lambda: self.root)

    def _drain(self, fd, seen):
        out, self.tried = self.tried, []
        return out, 0

    def set_(self, path="/sys/fs/bpf/arx-sec-1", **maps):
        fds = {"l_bpf": self.k.fd(), "l_prog": self.k.fd()}
        for n in ("tries", "occupied", "knobs", "judged"):
            fds[n] = self.k.fd()
            self.k.maps[fds[n]] = {}
        self.sets[path] = True
        self.k.set = types.SimpleNamespace(path=path, fds={**fds, **maps})
        return self.k.set

    def knob(self, maps, which=bpflsm.KNOB_SYSRQ):
        return struct.unpack("<IIQ", self.k.maps[maps["knobs"]][knob(which)])

    def says(self, s, which):
        return self.knob(s.fds, which)[0]


class InTheRoot(Fake):
    def test_a_provisional_one_until_the_set_and_then_the_sets(self):
        self.assertEqual(self.g.round(), [])
        first, maps = self.g.id, self.g.maps
        self.assertEqual((self.g.state, self.k.at[1]), ("on", [first]))
        self.assertEqual(self.k.progs[first]["maps"], maps)
        self.assertEqual(self.k.maps[maps["occupied"]], {bytes(4): struct.pack("<I", bpflsm.SET_SCHEMA)})
        self.assertEqual(self.knob(maps), (176, 0, 0))
        self.assertEqual(self.k.pins, {})
        s = self.set_()
        self.g.round(True, s)
        self.assertEqual(self.k.at[1], [self.g.id])
        self.assertNotEqual(self.g.id, first)
        self.assertEqual(self.k.progs[self.g.id]["maps"], s.fds)
        self.assertEqual(self.k.pins, {s.path + "/c_sysctl": self.g.id})
        self.assertEqual(self.knob(s.fds), (176, 0, 0))
        self.assertIsNone(self.g.maps)
        self.assertLessEqual(set(maps.values()), set(self.k.closed))
        # siempre hay uno: el nuevo se engancha antes de quitar el de antes
        self.assertEqual([w for w, _i in self.k.log], ["attach", "attach", "detach"])

    def test_a_quiet_round_changes_nothing(self):
        s = self.set_()
        self.g.round(True, s)
        n = len(self.k.log)
        for _ in range(5):
            self.assertEqual(self.g.round(True, s), [])
        self.assertEqual(len(self.k.log), n)

    def test_the_base_of_the_set_stays(self):
        s = self.set_()
        self.k.maps[s.fds["knobs"]][bytes(4)] = struct.pack("<IIQ", 16, 0, 5 * 10 ** 18)
        self.g.round(True, s)
        self.assertEqual(self.knob(s.fds), (16, 0, 0))          # la ventana de otro gate, no
        self.assertEqual(self.g.status()["sysrq"], 16)

    def test_what_a_window_gives_sysrq_enters_the_base(self):
        s = self.set_()
        self.g.round(True, s)
        self.g.window(int(1010e9))
        self.assertEqual(self.knob(s.fds), (176, 0, int(1010e9)))
        self.k.keys["kernel/sysrq"] = "64"
        self.g.round(True, s)
        self.assertEqual(self.knob(s.fds), (64 | 176, 0, int(1010e9)))
        self.k.keys["kernel/sysrq"] = "1"
        self.g.window(0)
        self.assertEqual(self.knob(s.fds), (0x1FF, 0, 0))
        self.k.keys["kernel/sysrq"] = "0"
        self.g.round(True, s)
        self.assertEqual(self.knob(s.fds)[0], 0x1FF)

    def test_a_window_that_ends_by_itself_leaves_its_last_value(self):
        s = self.set_()
        self.g.round(True, s)
        self.g.window(int(1010e9))
        self.k.keys["kernel/sysrq"] = "502"
        self.clock = 1011.0
        self.g.round(True, s)
        self.assertEqual(self.knob(s.fds), (502 | 176, 0, 0))
        self.k.keys["kernel/sysrq"] = "1"                       # sin ventana, lo que valga no cuenta
        self.g.round(True, s)
        self.assertEqual(self.knob(s.fds)[0], 502 | 176)

    def test_out_of_its_place_it_goes_back_and_says_so(self):
        s = self.set_()
        self.g.round(True, s)
        self.g.window(int(1010e9))
        self.k.at[1].clear()
        self.k.keys["kernel/sysrq"] = "1"
        got = self.g.round(True, s)
        self.assertEqual([e["what"] for e in got], ["lost"])
        f, = ftguard.findings(got)
        self.assertEqual((f["sev"], f["kind"]), ("crit", "kernel_switch"))
        self.assertIn("lo volvió a poner", f["detail"])
        self.assertEqual(self.k.at[1], [self.g.id])
        self.assertEqual(self.k.pins[s.path + "/c_sysctl"], self.g.id)
        self.assertEqual(self.knob(s.fds)[0], 176)              # lo que se cambió sin él no entra en la base
        self.assertEqual(self.g.round(True, s), [])

    def test_one_that_only_looks_stays_and_arxs_goes_after_it(self):
        s = self.set_()
        self.g.round(True, s)
        theirs = []
        for name, linked in (("sysctl_monitor", True), ("otro", False)):
            theirs.append(self.k.prog(name, "bb", 1000))
            if linked:
                self.k.links.add(theirs[-1])
            self.k.at[1].append(theirs[-1])
            for _ in range(4):
                self.assertEqual(self.g.round(True, s), [])
                self.assertEqual(self.k.at[1], [*theirs, self.g.id])
        self.assertEqual([o["name"] for o in self.g.status()["others"]], ["sysctl_monitor", "otro"])

    def test_one_that_changes_what_others_write_is_taken_out_and_said(self):
        s = self.set_()
        self.g.round(True, s)
        for name, linked in (("otro", False), ("otro", True), ("sysctl_monitor", True)):
            i = self.k.prog(name, "cc", changes=True)
            if linked:
                self.k.links.add(i)
            self.k.at[1].append(i)
            got = self.g.round(True, s) + self.g.round(True, s)
            self.assertEqual([(e["what"], e["why"], e["prog"]["name"]) for e in got], [("evicted", "changes", name)])
            self.assertEqual(self.k.at[1], [self.g.id])
            f, = ftguard.findings(got)
            self.assertEqual((f["sev"], f["kind"]), ("crit", "kernel_switch"))
            self.assertIn(name, f["detail"])
            self.assertIn("lo que otros escriben", f["why"])

    def test_one_it_cannot_take_out_is_tried_on_every_round(self):
        s = self.set_()
        self.g.round(True, s)
        self.k.at[1].insert(0, i := self.k.prog("otro", changes=True))
        with mock.patch.object(sysctlguard, "_take", side_effect=bpflsm.BpfError(errno.EBUSY, "detach")):
            self.assertEqual(self.g.round(True, s), [])
        self.assertIn(i, self.k.at[1])
        self.assertEqual([e["prog"]["id"] for e in self.g.round(True, s)], [i])

    def test_what_was_there_is_looked_at_as_soon_as_the_gate_has_its_set(self):
        looks, changes = self.k.prog("agente", "dd"), self.k.prog("otro", "de", changes=True)
        self.k.at[1] += [looks, changes]
        for _ in range(4):
            self.assertEqual(self.g.round(), [])
        self.assertEqual(self.k.at[1], [looks, changes, self.g.id])
        self.assertEqual([o["name"] for o in self.g.status()["others"]], ["agente", "otro"])
        s = self.set_()
        self.assertEqual([(e["why"], e["prog"]["id"]) for e in self.g.round(True, s)], [("changes", changes)])
        self.assertEqual(self.k.at[1], [looks, self.g.id])
        self.assertEqual([o["name"] for o in self.g.status()["others"]], ["agente"])

    def test_where_it_cannot_be_looked_at_every_other_one_goes(self):
        for gone in ("l_prog", "judged"):
            with self.subTest(gone=gone):
                s = self.set_()
                del s.fds[gone]
                g = sysctlguard.SysctlGuard(root=lambda: self.root)
                self.k.at[1] = [i := self.k.prog("sysctl_monitor")]
                self.assertEqual([(e["why"], e["prog"]["id"]) for e in g.round(True, s)], [("changes", i)])
                self.assertEqual((self.k.at[1], g.status()["guarded"]), ([g.id], False))
                self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 0)
                self.assertTrue(ftguard.sysctl_problems({"sysctl": g.status()}))
                g.leave()

    def test_others_can_be_put_once_no_program_of_the_server_changes_what_is_written(self):
        other = self.k.prog("suelto", changes=True)              # cargado, en ningún cgroup
        self.k.prog("sensor", kind=6, changes=True)              # de otro tipo: no cuenta
        s = self.set_()
        self.g.round(True, s)
        self.assertEqual(self.says(s, bpflsm.KNOB_NEW_VALUE), self.k.NUMBER)
        self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 0)
        self.assertTrue(self.g.status()["guarded"])
        del self.k.progs[other]
        self.clock += sysctlguard.JUDGE_EVERY_S - 1
        self.g.round(True, s)
        self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 0)
        self.clock += 1
        self.g.round(True, s)
        self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 1)
        with mock.patch.object(self.k, "judge", side_effect=AssertionError):       # hecho: nada más que mirar
            self.clock += 10 * sysctlguard.JUDGE_EVERY_S
            self.g.round(True, s)

    def test_another_program_asked_for_meanwhile(self):
        other, load, turns = self.k.prog("otro", kind=23), self.k.prog_load, []

        def and_another(*a, **kw):
            got = load(*a, **kw)
            self.k.judge(other)                     # otro hilo pide el suyo entre la carga y la lectura
            turns.append(got[0])
            return got
        s = self.set_()
        with mock.patch.object(bpflsm, "prog_load", and_another):
            self.g.round(True, s)
        self.assertEqual(len(turns), 1)
        self.assertEqual((self.says(s, bpflsm.KNOB_NEW_VALUE), self.says(s, bpflsm.KNOB_OPEN_TO_ALL)), (self.k.NUMBER, 1))

    def test_the_next_gate_looks_again_before_letting_others_be_put(self):
        s = self.set_()
        self.g.round(True, s)
        self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 1)
        self.k.prog("suelto", changes=True)
        order, real = [], self.k.map_update
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: (order.append((k, v[:4])), real(fd, k, v))):
            sysctlguard.SysctlGuard(root=lambda: self.root).round(True, s)
        self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 0)
        self.assertEqual(order[0], (knob(bpflsm.KNOB_OPEN_TO_ALL), bytes(4)))

    def test_without_the_reference_nothing_is_decided_yet(self):
        s = self.set_()
        self.k.at[1].append(i := self.k.prog("otro", changes=True))
        self.k.deny = {"reference": errno.EPERM}
        self.assertEqual(self.g.round(True, s), [])
        self.assertEqual((self.g.state, self.k.at[1]), ("on", [i, self.g.id]))
        self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 0)
        self.k.deny = {}
        self.assertEqual(self.g.round(True, s), [])
        self.clock += sysctlguard.JUDGE_EVERY_S
        self.assertEqual([e["prog"]["id"] for e in self.g.round(True, s)], [i])

    def test_an_answer_about_another_program_is_asked_again(self):
        s = self.set_()
        self.g.round(True, s)
        looks, changes = self.k.prog("a"), self.k.prog("b", changes=True)
        real, n = self.k.judge, [0]

        def crossed(i):                                          # otro hilo del gate pide otro programa entre medias
            real(i)
            n[0] += 1
            if n[0] % sysctlguard.JUDGE_TRIES:
                real(self.g.id)
        with mock.patch.object(self.k, "judge", crossed):
            self.assertEqual((self.g._changes(looks), self.g._changes(changes)), (False, True))
        for kind, want in ((23, True), (28, False), (6, False)):       # sin la suya, uno de sysctl cuenta como que cambia
            i = self.k.prog("c", kind=kind)
            with mock.patch.object(self.k, "judge", lambda _i: real(self.g.id)):
                self.assertEqual(self.g._changes(i), want, kind)
        self.assertFalse(self.g._changes(99999))                 # uno que ya no está

    def test_one_that_admits_no_other_gives_its_place(self):
        old = self.k.prog("solo", "ee")
        self.k.at[1].append(old)
        self.k.flags[1] = 0
        got = self.g.round()
        self.assertEqual([(e["what"], e["why"]) for e in got], [("evicted", "exclusive")])
        self.assertEqual((self.k.at[1], self.k.flags[1]), ([self.g.id], 2))

    def test_the_one_of_a_gate_that_left_none_to_carry_it_goes(self):
        orphan = self.k.prog("arx_sysctl", "aa")
        older = self.k.prog("arx_sysctl", "a0")
        self.k.at[1] += [orphan, older]
        self.assertEqual(self.g.round(), [])
        self.assertEqual(self.k.at[1], [self.g.id])

    def test_while_another_holds_the_set_its_program_decides(self):
        theirs = self.k.prog("arx_sysctl", "aa")
        self.k.at[1].append(theirs)
        self.sets["/sys/fs/bpf/arx-sec-7"] = True
        self.k.pins["/sys/fs/bpf/arx-sec-7/c_sysctl"] = theirs
        self.assertEqual(self.g.round(), [])
        self.assertEqual((self.g.state, self.k.at[1], self.g.fd), ("held", [theirs], None))
        self.assertEqual(self.g.status()["others"], [])
        s = self.set_()                                          # un conjunto propio no la cambia mientras siga ocupado
        self.g.round(True, s)
        self.assertEqual((self.g.state, self.k.at[1]), ("held", [theirs]))
        self.sets["/sys/fs/bpf/arx-sec-7"] = False
        self.g.round(True, s)
        self.assertEqual((self.g.state, self.k.at[1]), ("on", [self.g.id]))

    def test_while_the_gate_of_another_set_keeps_it_closed_it_waits(self):
        path = "/sys/fs/bpf/arx-sec-7"
        self.sets[path] = True
        fd = self.k.map_pins[path + "/knobs"] = self.k.fd()
        self.k.maps[fd] = {knob(bpflsm.KNOB_OPEN_TO_ALL): struct.pack("<IIQ", 0, 0, 0)}
        for s in (None, self.set_()):
            self.assertEqual(self.g.round(True, s), [])
            self.assertEqual((self.g.state, self.k.at[1], self.g.fd), ("error", [], None))
            self.assertIn("arx-sec-7", self.g.why)
        self.assertEqual(self.k.log, [])                         # ni se intenta
        self.k.maps[fd][knob(bpflsm.KNOB_OPEN_TO_ALL)] = struct.pack("<IIQ", 1, 0, 0)
        self.g.round(True, s)                                    # en la vuelta siguiente, sin esperar
        self.assertEqual((self.g.state, self.k.at[1]), ("on", [self.g.id]))

    def test_a_closed_set_nobody_holds_does_not_count(self):
        path = "/sys/fs/bpf/arx-sec-7"
        self.sets[path] = False
        fd = self.k.map_pins[path + "/knobs"] = self.k.fd()
        self.k.maps[fd] = {knob(bpflsm.KNOB_OPEN_TO_ALL): struct.pack("<IIQ", 0, 0, 0)}
        self.g.round()
        self.assertEqual(self.g.state, "on")

    def test_the_set_it_takes_over_gets_todays_program(self):
        theirs = self.k.prog("arx_sysctl", "a0")
        self.k.at[1].append(theirs)
        s = self.set_()
        self.k.pins[s.path + "/c_sysctl"] = theirs
        self.g.round()
        self.assertEqual(self.g.state, "held")
        self.g.round(True, s)
        self.assertEqual((self.g.state, self.k.at[1]), ("on", [self.g.id]))
        self.assertEqual(self.k.pins[s.path + "/c_sysctl"], self.g.id)

    def test_leaving(self):
        s = self.set_()
        self.g.round(True, s)
        mine = self.g.id
        with mock.patch.object(sysctlguard.os.path, "exists", lambda p: p in self.k.pins):
            self.g.leave()
            self.assertEqual((self.k.at[1], self.g.state, self.g.fd), ([mine], "off", None))     # con su conjunto
            self.k.at[1].clear()
            self.k.pins.clear()
            self.g.round()
            self.assertEqual(len(self.k.at[1]), 1)
            maps = self.g.maps
            self.g.round(False)                                                               # la protección, apagada
        self.assertEqual((self.k.at[1], self.g.state, self.g.maps), ([], "off", None))
        self.assertLessEqual(set(maps.values()), set(self.k.closed))

    def test_without_cgroup2_there_is_none_and_it_is_told(self):
        self.root = None
        self.assertEqual(self.g.round(), [])
        self.assertEqual((self.g.state, self.k.at[1]), ("none", []))
        (what, todo), = ftguard.sysctl_problems({"sysctl": self.g.status()})
        self.assertIn("cgroup2", what)

    def test_who_opens_the_keys_while_it_is_not_in_place(self):
        opened = lambda s: struct.unpack("<IIQ", self.k.maps[s.fds["knobs"]][b"\1\0\0\0"])[0]  # noqa: E731
        root, self.root, s = self.root, None, self.set_()
        self.g.round(True, s)
        self.assertEqual((self.g.state, opened(s)), ("none", 1))
        with mock.patch.object(bpflsm, "map_update", side_effect=AssertionError):
            self.g.round(True, s)                              # ya está dicho
        self.root = root
        self.g.round(True, s)
        self.assertEqual((self.g.state, opened(s)), ("on", 0))
        with mock.patch.object(sysctlguard.SysctlGuard, "_round", side_effect=OSError(5, "x")):
            self.g.round(True, s)
        self.assertEqual((self.g.state, opened(s)), ("error", 1))
        other = self.set_("/sys/fs/bpf/arx-sec-2")
        with mock.patch.object(bpflsm, "map_update", side_effect=OSError(1, "x")):
            self.g._tell_open(other)
        self.g._tell_open(other)                               # la vez siguiente lo vuelve a intentar
        self.assertEqual(opened(other), 1)
        for none in (None, types.SimpleNamespace(fds={}), types.SimpleNamespace(fds={"tries": 1})):
            self.g._tell_open(none)

    def test_a_failure_is_told_and_tried_again_later(self):
        for what in ("load", "attach", "query", "map"):
            g = sysctlguard.SysctlGuard(root=lambda: self.root)
            self.k.deny = {what: errno.EINVAL}
            g.round()
            self.assertEqual(g.state, "error", what)
            self.assertIn(what, g.why)
            self.assertEqual(self.k.at[1], [])
            self.assertIn(g.why[:20], ftguard.sysctl_problems({"sysctl": g.status()})[0][0])
            self.k.deny = {}
            g.round()
            self.assertEqual(g.state, "error")                    # aún no toca
            self.clock += sysctlguard.WAIT_S
            g.round()
            self.assertEqual(g.state, "on")
            g.leave()

    def test_a_set_it_cannot_pin_in_keeps_the_provisional(self):
        self.g.round()
        first = self.g.id
        self.k.deny = {"pin": errno.EPERM}
        s = self.set_()
        self.g.round(True, s)
        self.assertEqual((self.g.state, self.k.at[1], self.g.id, self.g.sec), ("error", [first], first, None))
        n = len(self.k.log)
        self.g.round(True, s)
        self.assertEqual(len(self.k.log), n)                       # con su espera
        self.k.deny = {}
        self.clock += sysctlguard.WAIT_S
        self.g.round(True, s)
        self.assertEqual((self.g.state, self.k.at[1], self.g.sec), ("on", [self.g.id], s))

    def test_a_set_that_is_gone(self):
        s = self.set_()
        self.g.round(True, s)
        s.fds = {}
        self.g.round()
        self.assertEqual((self.g.state, self.k.at[1], self.g.sec), ("on", [self.g.id], None))
        self.assertIsNotNone(self.g.maps)

    def test_what_the_provisional_stopped_is_not_lost(self):
        self.g.round()
        self.tried = [{"sender": 7, "sig": 245, "n": 1, "target": 0}]
        self.g.round(True, self.set_())
        self.assertEqual([a["sender"] for a in self.g.attempts()], [7])
        self.assertEqual(self.g.attempts(), [])

    def test_its_objects_are_born_guarded(self):
        seen = []

        @contextlib.contextmanager
        def creating():
            seen.append(len(self.k.progs) + len(self.k.maps))
            yield
        self.g.creating = creating
        self.g.round()
        self.assertEqual(seen, [0, 3])
        self.assertEqual(set(self.g.own_fds()), {self.g.fd, *self.g.maps.values()})

    def test_the_base_is_read_again_if_it_could_not_be_at_the_start(self):
        s, was = self.set_(), self.k.keys.pop("kernel/sysrq")
        self.g.round(True, s)
        self.assertNotIn(struct.pack("<I", bpflsm.KNOB_SYSRQ), self.k.maps[s.fds["knobs"]])
        self.k.keys["kernel/sysrq"] = was
        self.g.round(True, s)
        self.assertEqual(self.knob(s.fds)[0], sysctlguard.sysrq_mask(was))


class Unblock(Fake):
    """Cuando el núcleo no deja escribir el valor de un interruptor."""

    def setUp(self):
        super().setUp()
        self.dirs = {"": 1, "system.slice": 2, "system.slice/arx-gate.service": 3}
        self.k.at.update({2: [], 3: []})

    def test_the_one_that_refuses_it_goes_and_the_rest_stay(self):
        for where in (1, 2, 3):
            with self.subTest(where=where):
                a, bad, c = self.k.prog("a"), self.k.prog("malo", "77"), self.k.prog("c")
                self.k.at.update({1: [], 2: [a], 3: [c]})
                self.k.at[where].append(bad)
                g = sysctlguard.SysctlGuard(root=lambda: self.root)
                g.round()
                self.k.keys[FTRACE.decode()], self.k.blocks = "0", {FTRACE.decode(): bad}
                ftguard._failed.clear()
                with mock.patch.object(procsys, "probe", lambda key: (self.k.keys[key], None)):
                    ftguard.switch_on(ftguard.FTRACE_KEY)
                self.assertEqual(self.k.keys[FTRACE.decode()], "1")
                left = {i for ids in self.k.at.values() for i in ids}
                self.assertEqual(left, {a, c, g.id})
                e, = g.round()
                self.assertEqual((e["what"], e["why"], e["prog"]["id"], e["key"]), ("evicted", "blocks", bad, FTRACE.decode()))
                self.assertEqual(e["cgroup"], {1: "/", 2: "/system.slice", 3: "/system.slice/arx-gate.service"}[where])
                self.assertIn("kernel.ftrace_enabled", ftguard.findings([e])[0]["why"])
                g.leave()

    def test_one_by_link_goes_after_the_others(self):
        a, bad = self.k.prog("a"), self.k.prog("malo")
        self.k.links.add(bad)
        self.k.at[3] += [bad, a]
        self.g.round()
        self.k.keys[JIT.decode()], self.k.blocks = "0", {JIT.decode(): bad}
        self.assertTrue(self.g.unblock(ftguard.JIT_KEY))
        self.assertEqual(self.k.at[3], [a])
        linked, bad = self.k.prog("c"), self.k.prog("malo")
        self.k.links.add(linked)
        self.k.at[3] = [linked, bad]
        self.k.keys[JIT.decode()], self.k.blocks = "0", {JIT.decode(): bad}
        self.assertTrue(self.g.unblock(ftguard.JIT_KEY))
        self.assertEqual(self.k.at[3], [linked])
        self.assertNotIn(("detach", linked), self.k.log)


class TheSet(Fake):
    """Lo que el conjunto fijado (bpflsm.SecretGuard) hace con él."""

    def test_removing_a_set_takes_its_program_out(self):
        self.k.at[1] += [i := self.k.prog("arx_sysctl"), other := self.k.prog("a")]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(selfprotect, "_cg_root", lambda: self.root):
            path = os.path.join(d, "arx-sec-1")
            os.mkdir(path)
            for n in ("who", "c_sysctl"):
                with open(os.path.join(path, n), "w", encoding="ascii"):
                    pass
            self.k.pins[path + "/c_sysctl"] = i
            bpflsm.discard_set(path)
            self.assertFalse(os.path.exists(path))
            self.assertEqual(self.k.at[1], [other])
            os.mkdir(path)                                    # uno sin él (de un esquema menor), igual
            self.k.pins.clear()
            bpflsm.discard_set(path)
            os.mkdir(path)
            self.k.pins[path + "/c_sysctl"] = i               # y si el núcleo no deja quitarlo, el conjunto se quita
            self.k.at[1].append(i)
            self.k.deny = {"detach": errno.EPERM}
            bpflsm.discard_set(path)
            self.assertFalse(os.path.exists(path))

    def test_uninstalling_leaves_none(self):
        held, loose, other = self.k.prog("arx_sysctl"), self.k.prog("arx_sysctl"), self.k.prog("a")
        self.k.at[1] += [held, loose, other]
        self.sets["/sys/fs/bpf/arx-sec-3"] = True
        self.k.pins["/sys/fs/bpf/arx-sec-3/c_sysctl"] = held
        with mock.patch.object(selfprotect, "_cg_root", lambda: self.root), \
                mock.patch.object(selfprotect, "_relay_holding", lambda: None), \
                mock.patch.object(bpflsm, "discard_set") as gone:
            selfprotect.release_relay()
            self.assertEqual(self.k.at[1], [held, other])
            gone.assert_not_called()

    def test_an_older_set_gets_the_new_maps(self):
        last = ("killed", "core", "coreok", "swaps", "corepid", "keep", "half", "exit")
        root = ("lead", "gone") + bpflsm.TREE_MAPS + last
        for schema, names in ((3, ("knobs", "judged", *root)), (4, ("knobs", "judged", *root)),
                              (5, ("knobs", "judged", *root)), (bpflsm.SYSCTL_SCHEMA, root),
                              (bpflsm.ROOT_SCHEMA, bpflsm.TREE_MAPS + last), (bpflsm.TREE_WHO_SCHEMA, last)):
            with self.subTest(schema=schema):
                fds = {"ids": self.k.fd(), "occupied": self.k.fd(), "knobs": self.k.fd()}
                self.k.maps.update({fd: {} for fd in fds.values()})
                g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-9", dict(fds), {"ids": fds["ids"], "knobs": fds["knobs"]}, False)
                self.k.maps[fds["ids"]][struct.pack("<I", fds["knobs"])] = b"\1\0\0\0"
                g.schema = schema
                order = []
                with mock.patch.object(bpflsm, "map_info", lambda fd: {"id": fd}), \
                        mock.patch.object(bpflsm, "replace_pin", lambda fd, p: order.append((fd, os.path.basename(p)))), \
                        mock.patch.object(bpflsm.SecretGuard, "mend", lambda s, links, b: order.append("mend")):
                    self.assertTrue(g.upgrade_programs())
                    self.assertTrue(g.upgrade_programs())
                new = {n: g.fds[n] for n in names}
                self.assertEqual(order, [*((new[n], n) for n in names), "mend"])
                kept = set() if "knobs" in names else {fds["knobs"]}
                self.assertEqual(set(self.k.maps[fds["ids"]]), {struct.pack("<I", i) for i in {*new.values(), *kept}})
                self.assertEqual({n: g.ids[n] for n in new}, new)
                self.assertEqual(self.k.maps[fds["occupied"]][bytes(4)], struct.pack("<I", bpflsm.SET_SCHEMA))
                # lo que hubiera con ese nombre no vale en un conjunto que aún no lo traía
                self.assertEqual((g.fds["knobs"] != fds["knobs"], fds["knobs"] in self.k.closed), (not kept, not kept))

    def test_a_map_that_cannot_be_pinned_leaves_nothing_in_ids(self):
        fds = {"ids": self.k.fd()}
        self.k.maps[fds["ids"]] = {}
        g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-9", dict(fds), {}, False)
        g.schema = 4
        self.k.deny = {"pin": errno.EPERM}
        with mock.patch.object(bpflsm, "map_info", lambda fd: {"id": fd}), self.assertRaises(OSError):
            g.upgrade_programs()
        self.assertEqual((self.k.maps[fds["ids"]], g.fds, g.schema), ({}, fds, 4))

    def test_a_kernel_without_that_hook_still_has_the_set(self):
        class Btf:
            KIND_FUNC = 12
            gone: tuple = ()

            def __init__(self, *_a):
                pass

            def find(self, kind, name):
                return None if name in (*self.gone, bpflsm.SETATTR_HOOK) else 1

            def member(self, struct_, field):
                return None if field in self.gone else 8
        for gone, want in (("bpf_lsm_bpf", (None, 1)), ("bpf_lsm_bpf_prog", (1, None)), ("saved_dst_prog_type", (1, None)),
                           ("insnsi", (1, None))):
            Btf.gone = (gone,)
            off = bpflsm.sec_offsets(Btf())
            self.assertEqual((off["bpf"], off["prog"]), want, gone)
        for name in ("tgid", "group_leader", "bpf_lsm_file_open"):
            Btf.gone = (name,)
            self.assertIsNone(bpflsm.sec_offsets(Btf()), name)


class FirstLook(Fake):
    """Un conjunto nuevo averigua qué hacen los programas de sysctl de otros antes de poder negar ninguno."""

    def new(self):
        """Los mapas de un conjunto sin estrenar, con l_prog ya enganchado."""
        s = self.set_()
        s.fds["ids"] = self.k.fd()
        self.k.maps[s.fds["ids"]] = {}
        return s

    def test_the_number_and_the_door_are_there_before_the_gate_uses_it(self):
        s = self.new()
        self.k.prog("sysctl_monitor")
        self.assertTrue(sysctlguard.expect(s.fds))
        self.assertEqual(self.says(s, bpflsm.KNOB_NEW_VALUE), sysctlguard.UNKNOWN)
        i = self.k.prog("sysctl_monitor")                     # uno que solo mira, cargado mientras tanto
        self.k.judge(i)
        self.assertEqual(struct.unpack("<IIII", self.k.maps[s.fds["judged"]][bytes(4)])[1], 0)
        sysctlguard.prime(s.fds)
        self.assertEqual((self.says(s, bpflsm.KNOB_NEW_VALUE), self.says(s, bpflsm.KNOB_OPEN_TO_ALL)), (self.k.NUMBER, 1))
        self.assertFalse(sysctlguard.expect(s.fds), "ya lo sabe")
        self.g.round(True, s)
        self.assertEqual((self.says(s, bpflsm.KNOB_NEW_VALUE), self.says(s, bpflsm.KNOB_OPEN_TO_ALL)), (self.k.NUMBER, 1))

    def test_one_that_changes_what_is_written_keeps_it_closed(self):
        s = self.new()
        sysctlguard.expect(s.fds)
        self.k.prog("otro", changes=True)                     # también si entró mientras tanto
        sysctlguard.prime(s.fds)
        self.assertEqual(self.says(s, bpflsm.KNOB_NEW_VALUE), self.k.NUMBER)
        self.assertNotIn(knob(bpflsm.KNOB_OPEN_TO_ALL), self.k.maps[s.fds["knobs"]])

    def test_without_the_number_every_one_counts_until_the_gate_finds_out(self):
        for why in ("reference", "l_prog"):
            with self.subTest(why=why):
                s = self.new()
                self.assertTrue(sysctlguard.expect(s.fds))
                self.k.deny = {"reference": errno.EPERM} if why == "reference" else {}
                sysctlguard.prime({**s.fds, "l_prog": None} if why == "l_prog" else s.fds)
                self.k.deny = {}
                self.assertEqual(self.k.maps[s.fds["knobs"]], {})

    def test_a_set_without_those_maps_has_nothing_to_find_out(self):
        s = self.new()
        for gone in ("knobs", "judged"):
            self.assertFalse(sysctlguard.expect({k: v for k, v in s.fds.items() if k != gone}))
        self.assertEqual(self.k.maps[s.fds["knobs"]], {})

    def test_the_gate_closes_one_left_open_if_something_changes_what_is_written(self):
        s = self.new()
        sysctlguard.expect(s.fds)
        sysctlguard.prime(s.fds)
        self.k.prog("otro", changes=True)
        self.g.round(True, s)
        self.assertEqual(self.says(s, bpflsm.KNOB_OPEN_TO_ALL), 0)

    def repair(self, links, fail=None):
        """`mend` con esos enlaces: en qué orden se cargan, y lo que había en `knobs` al cargar cada uno."""
        s, seen = self.new(), []
        g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-9", s.fds, {}, False)
        real, off = self.k.prog_load, dict.fromkeys((*bpflsm.SEC_HOOKS, "bpf", "prog"), 1)

        def load(code, btf_id, name, **kw):
            if kw:
                return real(code, btf_id, name, **kw)
            seen.append((name.decode(), self.k.maps[s.fds["knobs"]].get(knob(bpflsm.KNOB_NEW_VALUE), b"")[:4]))
            if len(seen) == fail:
                raise bpflsm.BpfError(errno.ENOMEM, "load")
            return self.k.fd(), ""
        rows = [(h, link, lambda off, m: b"", k) for h, link, _b, k in bpflsm.SEC_PROGRAMS]
        with mock.patch.object(bpflsm, "SEC_PROGRAMS", rows), mock.patch.object(bpflsm, "sec_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "kernel_btf", lambda p: None), mock.patch.object(bpflsm, "prog_load", load), \
                mock.patch.object(bpflsm, "SEC_OPTIONAL_HOOKS", ()), mock.patch.object(bpflsm, "_fits", lambda h, f: True), \
                mock.patch.object(bpflsm, "attach", lambda fd: self.k.fd()), \
                mock.patch.object(bpflsm, "replace_pin", lambda fd, p: None), mock.patch.object(bpflsm.os, "close"):
            if fail:
                with self.assertRaises(OSError):
                    g.mend(links)
            else:
                g.mend(links)
        return s, seen

    def test_repairing_the_set_looks_first_too(self):
        number, unknown = struct.pack("<I", self.k.NUMBER), struct.pack("<I", sysctlguard.UNKNOWN)
        names = {link: k.decode() for _h, link, _b, k in bpflsm.SEC_PROGRAMS}
        s, seen = self.repair(list(names))
        self.assertEqual(seen[0], (names["l_prog"], unknown))
        self.assertEqual({n for _k, n in seen[1:]}, {number})
        self.assertEqual({k for k, _n in seen}, set(names.values()))
        s, seen = self.repair(["l_prog"])
        self.assertEqual((seen, self.says(s, bpflsm.KNOB_NEW_VALUE)), ([(names["l_prog"], unknown)], self.k.NUMBER))
        s, seen = self.repair(["l_bpf"])                      # sin tocar l_prog, nada que averiguar aquí
        self.assertEqual((seen, self.k.maps[s.fds["knobs"]]), ([(names["l_bpf"], b"")], {}))
        s, seen = self.repair(["l_prog", "l_bpf"], fail=1)
        self.assertEqual(self.k.maps[s.fds["knobs"]], {}, "sin l_prog, como antes")


class Calls(unittest.TestCase):
    """Los bpf_attr que recibe el núcleo."""

    def setUp(self):
        self.got = []

        class Lib:
            @staticmethod
            def syscall(nr, cmd, buf, size):
                attr = buf.raw[:size.value]
                self.got.append((cmd.value, attr))
                if cmd.value == bpflsm.BPF_PROG_QUERY:
                    at = struct.unpack_from("<Q", attr, 16)[0]
                    sysctlguard.ctypes.memmove(at, struct.pack("<III", 11, 12, 13), 12)
                    sysctlguard.ctypes.memmove(sysctlguard.ctypes.addressof(buf) + 12, struct.pack("<I", 2), 4)
                    sysctlguard.ctypes.memmove(sysctlguard.ctypes.addressof(buf) + 24, struct.pack("<I", 3), 4)
                return 0
        for p in (mock.patch.object(bpflsm, "_libc", Lib), mock.patch.object(bpflsm.platform, "machine", lambda: "x86_64")):
            p.start()
            self.addCleanup(p.stop)

    def test_query(self):
        self.assertEqual(sysctlguard.attached(9), (2, [11, 12, 13]))
        cmd, attr = self.got[0]
        self.assertEqual((cmd, struct.unpack_from("<III", attr), struct.unpack_from("<I", attr, 24)), (16, (9, 18, 0), (64,)))

    def test_attach_and_detach(self):
        sysctlguard.attach(9, 4)
        sysctlguard.detach(9, 4)
        self.assertEqual([(c, struct.unpack_from("<IIIII", a)) for c, a in self.got],
                         [(8, (9, 4, 18, 2, 0)), (9, (9, 4, 18, 0, 0))])

    def test_load(self):
        with mock.patch.object(ftguard, "loadable") as need:
            sysctlguard.load(OFF, {"tries": 1, "occupied": 2, "knobs": 3})
        need.assert_called_once()
        cmd, attr = self.got[0]
        self.assertEqual((cmd, struct.unpack_from("<I", attr)[0], struct.unpack_from("<I", attr, 68)[0]), (5, 23, 18))
        self.assertEqual(attr[48:58], b"arx_sysctl")
        self.assertEqual(ftguard.needed(23), (ftguard.JIT_KEY,))


class WhatItReads(unittest.TestCase):
    def test_the_cgroups_above(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(sysctlguard.cgroup_chain(d), [""])
            os.mkdir(os.path.join(d, "self"))
            with open(os.path.join(d, "self/cgroup"), "w", encoding="ascii", newline="\n") as f:
                f.write("1:name=systemd:/x\n0::/system.slice/arx-gate.service\n")
            self.assertEqual(sysctlguard.cgroup_chain(d), ["system.slice/arx-gate.service", "system.slice", ""])

    def test_every_program_of_the_kernel(self):
        asked = []
        with mock.patch.object(bpflsm, "next_id", lambda cmd, at: asked.append(cmd) or {0: 4, 4: 9, 9: 30}.get(at)):
            self.assertEqual(sysctlguard.all_progs(), [4, 9, 30])
        self.assertEqual(set(asked), {11})

    def test_the_link_of_a_program(self):
        info = {50: struct.pack("<III", 3, 1, 41), 51: struct.pack("<III", 2, 2, 42), 52: struct.pack("<III", 3, 3, 42)}
        closed = []
        with mock.patch.object(bpflsm, "next_id", lambda cmd, at: at + 1 if at < 3 else None), \
                mock.patch.object(bpflsm, "_sys", lambda cmd, attr: 49 + struct.unpack_from("<I", attr)[0]), \
                mock.patch.object(bpflsm, "obj_info", lambda fd, n: info[fd].ljust(n, b"\0")), \
                mock.patch.object(bpflsm, "_close_quiet", closed.append):
            self.assertEqual(sysctlguard.link_of(42), 52)
            self.assertEqual(closed, [50, 51])
            self.assertIsNone(sysctlguard.link_of(43))

    def test_who_a_program_is(self):
        raw = bytearray(232)
        struct.pack_into("<II8s", raw, 0, 23, 77, b"\1\2\3\4\5\6\7\x08")
        struct.pack_into("<I", raw, 48, 1000)
        raw[64:70] = b"nombre"
        with mock.patch.object(bpflsm, "obj_info", lambda fd, n: bytes(raw)):
            self.assertEqual(sysctlguard.describe(3), {"type": 23, "id": 77, "tag": "0102030405060708", "uid": 1000, "name": "nombre"})


class InTheKeeper(Fake):
    """Keeper: en cada vuelta, con la ventana, al leer los intentos y al irse."""

    def keeper(self):
        k = object.__new__(selfprotect.Keeper)
        k.cfg, k.events, k.lock, k.sec, k.sg = {"protect": {"enabled": True}}, [], selfprotect.threading.Lock(), None, None
        k.mg = k.bt = k.kc = k.extra_fds = k._server = None
        k.windows, k.word, k.unlocked_until = [], None, 0.0
        k.fg = ftguard.Guard()
        k.fg.cg = self.g
        k._follow_stop = selfprotect.threading.Event()
        return k

    def sync(self, k):
        class Stop(Exception):
            pass

        def stop(*_a):
            raise Stop
        with mock.patch.object(selfprotect.Keeper, "_remember_dns_watch", lambda s: None), \
                mock.patch.object(selfprotect.Keeper, "_slice_writer_mode", lambda s: "off"), \
                mock.patch.object(bpflsm, "available", lambda: (True, "")), \
                mock.patch.object(ftguard.Guard, "round", lambda s, w: []), \
                mock.patch.object(selfprotect, "arx_procs", stop), self.assertRaises(Stop):
            k.sync()

    def test_every_round_with_the_set_it_is_registered_in(self):
        k = self.keeper()
        self.sync(k)
        self.assertEqual(self.g.state, "on")
        k.sec = self.set_()
        for registered in (None, False, True):
            with mock.patch.object(selfprotect.Keeper, "_registered", lambda s, r=registered: r):
                self.sync(k)
            self.assertEqual(self.g.sec is k.sec, bool(registered))
        self.k.at[1].clear()
        with mock.patch.object(selfprotect.Keeper, "_registered", lambda s: True):
            self.sync(k)
        self.assertEqual([(e["action"], e["what"]) for e in k.events], [("kernel_switch", "lost")])
        self.assertIn(self.g.fd, k._arx_fds())

    def test_with_the_protection_off_there_is_none(self):
        k = self.keeper()
        self.sync(k)
        k.cfg = {"protect": {"enabled": False}}
        k.sg = object()
        self.sync(k)
        self.assertEqual(self.g.state, "on")              # apagarla solo en la configuración no la quita
        k.sg = None
        self.sync(k)
        self.assertEqual((self.g.state, self.k.at[1]), ("off", []))

    def test_the_window_of_an_account(self):
        k = self.keeper()
        self.sync(k)
        with mock.patch.object(selfprotect.time, "time", lambda: 5000.0), \
                mock.patch.object(obstime, "_readings", lambda: (5000.0, 100.0, "arranque")), \
                mock.patch.object(selfprotect.time, "monotonic_ns", lambda: 7 * 10 ** 9), \
                mock.patch.object(selfprotect.config, "load_config", dict):
            k._unlock_until(5060.0, 1, "unlock")
            self.assertEqual(self.knob(self.g.maps)[2], 67 * 10 ** 9)
            k._unlock_until(0.0, 1, "lock")
        self.assertEqual(self.knob(self.g.maps)[2], 0)

    def test_what_it_stopped_before_having_a_set(self):
        k = self.keeper()
        self.sync(k)
        self.tried = [{"sender": 7, "sig": 245, "n": 3, "target": 1, "comm": "sysctl", "uid": 0}]
        e, = k.poll()
        self.assertEqual((e["action"], e["sender"], e["sig"], e["n"], e["target"], e["comm"]),
                         ("self_denied", 7, 245, 3, 1, "sysctl"))

    def test_when_the_gate_goes(self):
        k = self.keeper()
        self.sync(k)
        with mock.patch.object(selfprotect.Keeper, "leave_secrets", lambda s: None), \
                mock.patch.object(selfprotect.Keeper, "_close_epoch", lambda s: None):
            k.close()
        self.assertEqual((self.g.state, self.k.at[1]), ("off", []))


class Told(unittest.TestCase):
    def setUp(self):
        from arx.modules import sysctls
        self.boot = {"net.core.bpf_jit_enable": ("0", "/etc/sysctl.d/90-x.conf")}
        for name, fn in (("at_boot", lambda: self.boot), ("cmdline_value", lambda key: None)):
            p = mock.patch.object(sysctls, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def finding(self, **e):
        got = [f for f in selfprotect.findings([{"at": 1.0, "action": "self_denied", "sender": 9, "comm": "sysctl",
                                                 "exe": "/usr/sbin/sysctl", "uid": 0, "n": 2, **e}])]
        self.assertEqual(len(got), 1)
        return got[0]

    def test_each_attempt_says_what_it_was(self):
        f = self.finding(sig=245, target=1)
        self.assertEqual(f["sev"], "crit")
        self.assertIn("cambiar net.core.bpf_jit_enable", f["detail"])
        self.assertIn("/etc/sysctl.d/90-x.conf lo pone en 0 al arrancar el servidor", f["why"])
        g = self.finding(sig=245, target=sysctlguard.OPENED + 1)
        self.assertIn("/etc/sysctl.d/90-x.conf lo pone en 0 al arrancar el servidor", g["why"])
        for e in (self.finding(sig=245, target=0), self.finding(sig=245, target=sysctlguard.OPENED),
                  self.finding(sig=245, target=sysctlguard.OPENED + 2), self.finding(sig=245, target=99)):
            self.assertIn("si ese programa es tuyo", e["why"])
        self.assertEqual(g["sev"], "high")
        self.assertIn("abrir net.core.bpf_jit_enable para escribir", g["detail"])
        self.assertEqual(len({f["fp_key"], g["fp_key"], self.finding(sig=245, target=sysctlguard.OPENED)["fp_key"],
                              self.finding(sig=245, target=0)["fp_key"]}), 4)
        f = self.finding(sig=244, target=2)
        self.assertEqual(f["sev"], "high")
        self.assertIn("kernel.sysrq", f["detail"])
        self.assertIn("arx protect unlock", f["why"])
        f = self.finding(sig=241, target=8)
        self.assertEqual(f["sev"], "med")
        self.assertIn("poner un programa de sysctl en un cgroup", f["detail"])
        self.assertEqual(self.finding(sig=241, target=28)["detail"], f["detail"])
        f = self.finding(sig=241, target=9)
        self.assertEqual(f["sev"], "crit")
        self.assertIn("quitar un programa de sysctl de un cgroup", f["detail"])
        f = self.finding(sig=241, target=104)
        self.assertEqual(f["sev"], "crit")
        self.assertIn("que cambia lo que escriben otros", f["detail"])
        self.assertIn("los que solo miran se pueden usar", f["why"])

    def test_status_and_doctor(self):
        base = {"switches": {"kernel.ftrace_enabled": {"value": "1", "ok": True, "why": None}}}
        for cg, bad in (({"state": "on", "guarded": True}, False), ({"state": "on", "guarded": None}, False),
                        ({"state": "held"}, False), ({"state": "off"}, False), (None, False),
                        ({"state": "on", "guarded": False}, True), ({"state": "error", "why": "EPERM"}, True),
                        ({"state": "none"}, True)):
            st = {**base, "sysctl": cg}
            self.assertEqual(bool(ftguard.status_lines(st)), bad, cg)
            with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: st):
                self.assertEqual(doctor.check_kernel_switches({})["status"], doctor.WARN if bad else doctor.OK, cg)


class InTheGate(unittest.TestCase):
    def test_it_is_on_before_the_first_look_at_the_switches(self):
        order = []
        with mock.patch.object(sysctlguard.SysctlGuard, "round", lambda s, w=True, sec=None: order.append(("round", w)) or [{"what": "lost"}]), \
                mock.patch.object(ftguard.Guard, "start", lambda s, w=True: order.append(("start", w)) or True), \
                mock.patch.object(bpflsm, "available", lambda: (True, "")):
            fg = gate._switches({"protect": {"enabled": True}})
        self.assertEqual(order, [("round", True), ("start", True)])
        fg.on = False
        self.assertEqual(fg.round(False), [{"what": "lost"}])
        self.assertEqual(fg.round(False), [])

    def test_the_unit_can_list_the_programs_of_a_cgroup(self):
        with open(gate.__file__, encoding="utf-8", newline="\n") as f:
            caps = [x for x in f.read().split("\n") if x.startswith("CapabilityBoundingSet=")]
        self.assertTrue(caps and all("CAP_NET_ADMIN" in c.split("=")[1].split() for c in caps))


if __name__ == "__main__":
    unittest.main()

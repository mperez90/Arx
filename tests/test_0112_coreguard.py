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
from arx.modules import selfprotect, setup  # noqa: E402

cg = coreguard
S, O, QUIET, TELL, TOOLS = cg.SESSIONS, cg.OTHERS, cg.QUIET, cg.TELL, cg.TOOLS
NOW, PID, UNSET = 10 ** 9, 900, 0xFFFFFFFF
CORE, COREOK, SWAPS, WHO, OCCUPIED, TRIES = 3, 4, 5, 6, 7, 8
MAPS = {"core": CORE, "coreok": COREOK, "swaps": SWAPS, "who": WHO, "occupied": OCCUPIED, "tries": TRIES}
# un núcleo inventado: dónde está cada campo, y sus números
REGS = {"nr": 0x78, "nr_size": 8, "load_nr": 246, "load_flags": 0x38, "load_segs": 0x60, "file_nr": 320, "file_flags": 0x48}
OFF = {"tgid": 0x10, "group_leader": 0x18, "start": 0x28, "loginuid": 0x30, "mm": 0x38, "exe_file": 0x40, "f_inode": 0x20,
       "f_mode": 0x08, "i_sb": 0x28, "i_ino": 0x48, "i_generation": 0x50, "s_dev": 0x10, "i_flags": 0x0C, "i_mode": 0x00,
       "i_rdev": 0x4C + 0x10, "kexec_regs": REGS,
       "reasons": {"LOCKDOWN_KCORE": 20, "LOCKDOWN_DEV_MEM": 2, "LOCKDOWN_MODULE_SIGNATURE": 1, "LOCKDOWN_HIBERNATION": 5}}
MM, EXE, EXE_INODE, EXE_SB, FILE, INODE, PT = (0x100000 * i for i in range(2, 9))
KEY = bpflsm.file_key(0x800002, 77, 5)
WAYS = {cg.KCORE: 20, cg.DEVMEM: 2, cg.MODULE: 1, cg.HIBERNATE: 5}


def u32(*n):
    return struct.pack(f"<{len(n)}I", *(x & 0xFFFFFFFF for x in n))


def u64(*n):
    return struct.pack(f"<{len(n)}Q", *(x & 0xFFFFFFFFFFFFFFFF for x in n))


class Programs(unittest.TestCase):
    def ask(self, *args, flags=None, session=False, until=0, role=None, vacant=False, exe=0, pid=PID, off=None,
            maps=MAPS, call=None, swaps=(), file=None, start=70):
        """(lo que devuelve, {marca: destino} de lo apuntado). `flags`: {código: qué se hace}; `exe`: los códigos que se
        le dejan al ejecutable de quien lo pide; `call`: (número, banderas, segmentos) de su llamada; `file`: (modo, tipo,
        banderas, dispositivo) del fichero que abre."""
        off = OFF if off is None else off
        who = {} if role is None else {bpflsm.who_key(pid, role, 70): u32(1)}
        self.vm = vm = VM({
            CORE: HashMap(4, 16, {u32(c): struct.pack("<IIQ", f, 0, until) for c, f in (flags or {}).items()}),
            COREOK: HashMap(16, 4, {KEY: u32(sum(1 << c for c in exe))} if exe else {}),
            SWAPS: HashMap(4, 4, {u32(d): u32(1) for d in swaps}), WHO: HashMap(16, 4, who),
            OCCUPIED: HashMap(4, 4, {} if vacant else {bytes(4): u32(6)}), TRIES: HashMap(4, 48)}, pid=pid, now=NOW)
        put = vm.put
        put(CTX, u64(*(x | 0xABCD << 32 if x < 0x1000 else x for x in args)))       # la mitad alta no se mira
        for at, data in ((TASK + OFF["group_leader"], u64(TASK)), (TASK + OFF["start"], u64(start * bpflsm.NSEC_PER_TICK)),
                         (TASK + OFF["loginuid"], u32(1000 if session else UNSET)), (TASK + OFF["mm"], u64(MM)),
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
        got = vm.run(self.program(off, maps))
        tried = {}
        for k, v in vm.items(TRIES).items():
            _n, sig, target = struct.unpack_from("<QQQ", v)
            self.assertEqual(k, bpflsm.try_key(pid, sig))
            tried[sig] = target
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
        self.assertEqual(self.ask(20, flags={cg.KCORE: S | O}, pid=1)[0], self.DENIED)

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
        self.assertEqual(self.ask(FILE, flags=self.RULE, swaps=(0x800003,), file=file, pid=1), (0, {}))
        self.assertEqual(self.ask(FILE, flags=self.RULE, swaps=(0x800003,), file=file, until=NOW + 1), (0, {}))


class TheTables(unittest.TestCase):
    def test_they_are_in_the_set(self):
        by_hook = {hook: (link, build) for hook, link, build, _name in bpflsm.SEC_PROGRAMS}
        for hook, name in cg.HOOKS.items():
            self.assertEqual(bpflsm.SEC_HOOKS[hook], name)
            self.assertIn(hook, bpflsm.SEC_OPTIONAL_HOOKS)
            self.assertEqual(by_hook[hook][0], f"l_{hook}")
            self.assertIn(f"l_{hook}", bpflsm.SEC_LINKS)
            self.assertGreater(len(by_hook[hook][1](OFF, MAPS)), 16)
        self.assertEqual(bpflsm.SEC_NEW_MAPS[bpflsm.CORE_SCHEMA], cg.MAPS)
        self.assertEqual([bpflsm.SEC_MAP_SPECS[n][:3] for n in cg.MAPS],
                         [(4, 16, cg.MAX_RULES), (16, 4, cg.MAX_OK), (4, 4, cg.MAX_SWAPS)])
        for n in cg.MAPS:
            self.assertIn(n, bpflsm.SEC_RDONLY_PROG)
            self.assertIn(n, bpflsm.SEC_OPTIONAL)
        self.assertLessEqual(len(cg.NAMES), cg.MAX_RULES)

    def btf(self, reasons=OFF["reasons"], gone=()):
        fields = {("file", "f_mode"): 8, ("inode", "i_flags"): 12, ("inode", "i_mode"): 0, ("inode", "i_rdev"): 0x5C,
                  ("task_struct", "loginuid"): 0x30, ("task_struct", "mm"): 0x38, ("mm_struct", "exe_file"): 0x40}
        return types.SimpleNamespace(member=lambda s, f: None if f in gone else fields.get((s, f)), types=True), reasons

    def test_what_each_hook_needs(self):
        for reasons, gone, want in ((OFF["reasons"], (), set()), ({}, (), {"core"}), ({"OTHER": 1}, (), {"core"}),
                                    (OFF["reasons"], ("i_flags",), {"swap"}), (OFF["reasons"], ("loginuid", "mm"), set())):
            btf, known = self.btf(reasons, gone)
            with mock.patch.object(kshield, "enum_values", lambda t, name: known), \
                    mock.patch.object(modguard, "kexec_regs", lambda t: REGS):
                hooks, extra = cg.needs(btf)
            self.assertEqual({h for h, need in hooks.items() if None in need.values()}, want)
            self.assertEqual(extra["kexec_regs"], REGS)
            self.assertEqual(extra["loginuid"], None if "loginuid" in gone else 0x30)


class WhatThisServerUses(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.journal = {"got": None, "thread": None}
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

    def test_a_laptop(self):
        for text, want in (("10\n", True), ("9", True), ("31\n", True), ("3\n", False), ("1\n", False), ("", False),
                           ("x\n", False)):
            with mock.patch.object(cg, "CHASSIS", self.put("chassis", text)):
                self.assertIs(cg.laptop(), want, text)

    def test_what_the_journal_says(self):
        asked = []

        def run(argv, **k):
            asked.append(argv)
            return types.SimpleNamespace(stdout=out)
        for out, want in (("Starting systemd-hibernate.service\n", True), ("\n", False), ("", False), (None, False)):
            with mock.patch.object(cg.runcmd, "tool", lambda name: "/usr/bin/" + name), mock.patch.object(cg.runcmd, "run", run):
                self.assertIs(cg._in_journal(), want)
        self.assertIn("--unit=systemd-hibernate.service", asked[0])
        with mock.patch.object(cg.runcmd, "tool", lambda name: None):
            self.assertIs(cg._in_journal(), False)
        with mock.patch.object(cg.runcmd, "tool", lambda name: name), \
                mock.patch.object(cg.runcmd, "run", side_effect=cg.runcmd.subprocess.TimeoutExpired("journalctl", 1)):
            self.assertIs(cg._in_journal(), False)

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

    def test_the_base_that_was_kept(self):
        self.assertEqual(cg.clean_base({"modules": ["b", "a", "a"], "hibernate": "used", "at": 5, "x": 1}),
                         {"modules": ["a", "b"], "hibernate": "used", "at": 5})
        for how, want in ((None, None), ("", ""), ("accepted", "accepted"), ("laptop", ""), (True, "")):
            self.assertEqual(cg.clean_base({"modules": [], "hibernate": how, "at": "x"}),
                             {"modules": [], "hibernate": want, "at": 0}, how)
        self.assertEqual(cg.clean_base({"modules": []})["hibernate"], None)
        for bad in (None, [], {}, {"modules": "zfs"}):
            self.assertIsNone(cg.clean_base(bad))
        core = {"modules": ["zfs"], "hibernate": "", "at": 3}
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
    CLEAN = {"modules": [], "hibernate": "", "at": 1}

    def test_a_server_that_used_none_of_it(self):
        self.assertEqual(cg.rules(self.CLEAN, True), {
            cg.KCORE: S | O, cg.DEVMEM: S, cg.HIBERNATE: S | O | QUIET, cg.SWAP: S | O | TOOLS, cg.MODULE: S | O,
            cg.KEXEC: S | O, cg.CRASH: S | TELL})

    def test_what_changes_them(self):
        self.assertEqual(cg.rules(self.CLEAN, False)[cg.DEVMEM], S | O)
        self.assertEqual(cg.rules(self.CLEAN, None)[cg.DEVMEM], S)
        for how in ("used", "accepted", None):
            self.assertEqual(cg.rules({**self.CLEAN, "hibernate": how}, True)[cg.HIBERNATE], 0, how)
        self.assertEqual(cg.rules({**self.CLEAN, "modules": ["zfs"]}, True)[cg.MODULE], S | TELL)
        self.assertEqual(set(cg.rules(self.CLEAN, True, memory=False)), {cg.MODULE, cg.KEXEC, cg.CRASH})
        self.assertEqual(set(cg.rules(self.CLEAN, True, code=False)), {cg.KCORE, cg.DEVMEM, cg.HIBERNATE, cg.SWAP})

    def test_the_executables(self):
        paths = {"/usr/sbin/makedumpfile": kshield.X_KCORE, "/usr/sbin/blkid": kshield.X_SWAP,
                 "/usr/bin/runc": kshield.X_RUNTIME, "/opt/x": kshield.X_DEVMEM | kshield.X_SWAP}
        with mock.patch.object(kshield, "exempt_paths", lambda learned: {p: n for p, n in paths.items() if p in learned}), \
                mock.patch.object(cg, "file_ids", lambda want: {p: p.encode() for p in want}):
            self.assertEqual(cg.allowed(paths), {b"/usr/sbin/makedumpfile": 1 << cg.KCORE, b"/usr/sbin/blkid": 1 << cg.SWAP,
                                                 b"/opt/x": 1 << cg.DEVMEM | 1 << cg.SWAP})
        for tool in ("systemd-logind", "systemd-sleep", "swapon", "btrfs"):
            self.assertIn(tool, kshield.SWAP_TOOLS)


class TheBase(unittest.TestCase):
    def setUp(self):
        self.c, self.there = cg.CoreGuard(), ["zfs"]
        p = mock.patch.object(cg, "foreign_modules", lambda: list(self.there))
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
        had = {"modules": ["zfs"], "hibernate": "", "at": 1}
        self.there, self.c.told = ["nvidia"], True
        kept = {"modules": ["zfs"], "hibernate": ""}
        self.assertEqual(self.look(had, wish=True), (kept, {}))
        self.assertIs(self.c.hibernates(), False)
        both = {"modules": ["nvidia", "zfs"], "hibernate": ""}
        self.assertEqual(self.look(had, window=True), (both, {"modules": ["nvidia"]}))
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
        self.fds = {"core": 1, "coreok": 2, "swaps": 3, **{f"l_{h}": 9 for h in cg.HOOKS}, **links}
        self.maps = {1: {}, 2: {}, 3: {}}
        self.wrote = []


class TheMaps(unittest.TestCase):
    BASE = {"modules": [], "hibernate": "", "at": 1}

    def setUp(self):
        self.c, self.sec, self.fail = cg.CoreGuard(), Sec(), False
        self.c.base = dict(self.BASE)
        self.ok, self.dev = {b"k" * 16: 1 << cg.SWAP}, {0x800003}

        def update(fd, k, v, flags=0):
            if self.fail:
                raise OSError(1, "no")
            self.sec.maps[fd][k] = v
            self.sec.wrote.append((fd, k))
        for p in (mock.patch.object(bpflsm, "map_update", update),
                  mock.patch.object(bpflsm, "map_delete", lambda fd, k: self.sec.maps[fd].pop(k)),
                  mock.patch.object(bpflsm, "map_items", lambda fd, *spec: dict(self.sec.maps[fd])),
                  mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 100),
                  mock.patch.object(cg, "allowed", lambda learned: self.ok), mock.patch.object(cg, "swap_ids", lambda: self.dev),
                  mock.patch.object(kshield, "strict_devmem", lambda: True)):
            p.start()
            self.addCleanup(p.stop)

    def rule(self, code):
        return struct.unpack("<IIQ", self.sec.maps[1][u32(code)])

    def test_what_goes_in(self):
        self.c.prepare(None)
        self.c.open()
        self.assertTrue(self.c.apply(self.sec))
        self.assertEqual({k: self.rule(k) for k in cg.NAMES}, {k: (f, 0, 0) for k, f in cg.rules(self.BASE, True).items()})
        self.assertEqual((self.sec.maps[2], self.sec.maps[3]), ({b"k" * 16: u32(1 << cg.SWAP)}, {u32(0x800003): u32(1)}))
        self.assertEqual([fd for fd, _k in self.sec.wrote], [2, 3] + [1] * 7, "lo que pasa, antes que lo que se niega")
        self.assertEqual(self.c.flags(), cg.rules(self.BASE, True))
        self.sec.wrote.clear()
        self.assertTrue(self.c.apply(self.sec))
        self.assertEqual(self.sec.wrote, [])

    def test_what_is_no_longer_there(self):
        self.c.prepare(None)
        self.c.apply(self.sec)
        self.ok, self.dev = {}, set()
        self.c.prepare(None, memory=False)
        self.c.apply(self.sec)
        self.assertEqual((self.sec.maps[2], self.sec.maps[3]), ({}, {}))
        self.assertEqual(set(self.c.flags()), {cg.MODULE, cg.KEXEC, cg.CRASH})

    def test_the_window(self):
        self.c.prepare(None)
        self.c.open(5 * 10 ** 9, 9 * 10 ** 9)
        self.c.apply(self.sec)
        self.assertEqual({self.rule(k)[2] for k in cg.NAMES}, {9 * 10 ** 9 - 100})
        self.sec.wrote.clear()
        self.c.open(9 * 10 ** 9 + 1000)                          # el mismo plazo, calculado otra vez
        self.c.apply(self.sec)
        self.assertEqual(self.sec.wrote, [])
        self.c.open(7 * 10 ** 9)
        self.c.apply(self.sec)
        self.assertEqual(self.rule(cg.KCORE)[2], 7 * 10 ** 9 - 100)
        self.c.open()
        self.c.apply(self.sec)
        self.assertEqual(self.rule(cg.KCORE)[2], 0)

    def test_a_gate_that_comes_back(self):
        self.c.prepare(None)
        self.c.open(9 * 10 ** 9)
        self.c.apply(self.sec)
        back = cg.CoreGuard()                                    # aún no ha mirado este servidor
        back.open()
        self.assertTrue(back.apply(self.sec))
        self.assertEqual(self.rule(cg.KCORE), (S | O, 0, 0), "lo que había, sin la ventana que ya no está")
        self.assertEqual(self.sec.maps[2], {b"k" * 16: u32(1 << cg.SWAP)})

    def test_when_it_cannot_be_written(self):
        self.c.prepare(None)
        self.fail = True
        self.assertFalse(self.c.apply(self.sec))
        self.assertEqual((self.c.flags(), self.c.status()["on"]), ({}, False))
        self.fail = False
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
            self.assertEqual(st["rules"]["swap"], S | O | TOOLS)
            self.c.base = {**self.BASE, "hibernate": "used"}
            self.assertIs(self.c.status()["ask"], False)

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
            self.assertFalse(self.c.tells(ev))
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
        self.applied = []
        for p in (mock.patch.object(cg, "foreign_modules", lambda: list(self.there)),
                  mock.patch.object(cg.CoreGuard, "apply", lambda c, sec: self.applied.append((sec, c.until, c._want))),
                  mock.patch.object(cg, "allowed", lambda learned: {}), mock.patch.object(cg, "swap_ids", set),
                  mock.patch.object(kshield, "strict_devmem", lambda: True),
                  mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 0)):
            p.start()
            self.addCleanup(p.stop)

    def core(self):
        return {k: v for k, v in self.k.auth["host"]["core"].items() if k != "at"}

    def test_the_first_round(self):
        self.there = ["zfs"]
        self.k._core().told = False
        self.k._sync_core()
        self.assertEqual(self.core(), {"modules": ["zfs"], "hibernate": ""})
        self.assertEqual([(e["action"], e["added"], e["later"]) for e in self.k.events],
                         [("self_host_core", {"modules": ["zfs"]}, False)])
        self.k._persist_auth.assert_called_once_with()
        self.k._sync_memlock.assert_called_once_with()
        (sec, until, want), = self.applied
        self.assertEqual((sec, until, want["core"][u32(cg.MODULE)]), (self.k.sec, 0, S | TELL))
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
        for field in ("unlocked_until", "mod_unlocked_until"):
            with mock.patch.object(self.k, field, selfprotect.time.time() + 60):
                self.k._sync_core()
                self.assertGreater(self.applied[-1][1], selfprotect.time.monotonic_ns() + 50 * 10 ** 9, field)
            self.assertEqual(self.core()["modules"], sorted(self.there))
            self.k._sync_core()
            self.assertEqual(self.applied[-1][1], 0)
            self.there = [*self.there, field]
        self.assertEqual([e["later"] for e in self.k.events], [True, True])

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
            self.assertEqual(f["sev"], "med" if code == cg.SWAP else "high")
            self.assertEqual(f["kind"], "kernel_code_denied" if code in (cg.MODULE, cg.KEXEC, cg.CRASH) else "memory_access")
            texts.add(f["detail"])
        self.assertEqual(len(texts), len(cg.NAMES))

    def test_what_was_let_through(self):
        f = self.find(target=cg.MODULE | cg.WIDE)
        self.assertEqual((f["kind"], f["sev"]), ("kernel_code_load", "info"))
        self.assertNotEqual(f["fp_key"], self.find(target=cg.MODULE)["fp_key"])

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


if __name__ == "__main__":
    unittest.main()

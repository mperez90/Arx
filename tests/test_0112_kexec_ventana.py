"""0.1.2 · kexec con la ventana de una cuenta para todos, y quién pide cada módulo (modguard).

Los programas de verdad del guardián de módulos, corridos aquí por un intérprete pequeño: qué deciden con cada clase de
proceso, y lo que dejan apuntado.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm as b, intrusion, kdoors, modguard as m, selfprotect  # noqa: E402
from test_0112_cuentas_gate import _Gate  # noqa: E402

M64 = (1 << 64) - 1
UNSET = 0xFFFFFFFF                       # loginuid de lo que no nació de un inicio de sesión
USER_CG, UNIT_CG = 1000, 2000            # el cgroup de primer nivel: user.slice, y otro
STATE, LOG, REQS, SEQ, WIN, KDUMP, EXES, NAMES, DOORS = 3, 4, 5, 6, 7, 8, 9, 10, 11
REGS = {"nr": 0x40, "nr_size": 8, "load_nr": 246, "load_flags": 0x50, "load_segs": 0x60, "file_nr": 320,
        "file_flags": 0x58}
IDENT = {"group_leader": 0x10, "mm": 0x18, "start": 0x20, "exe_file": 0x28, "f_inode": 0x30, "i_ino": 0x38,
         "i_sb": 0x40, "s_dev": 0x48, "i_generation": 0x50}
OFF = {"arg": {"read": 1, "load": 0, "request": 0, "file": 0, "ptrace": 1, "child": 0}, "loginuid": 0x700,
       "sessionid": 0x704, "kexec": REGS, "ident": IDENT,
       "unit": {"cgroups": 0x60, "dfl_cgrp": 0x68, "kn": 0x70, "level": 0x78, "name": 0x80}}
NOW = 100 * 10 ** 9
START = 4200                             # el comienzo de quien corre, en ticks
KEXEC, KERNEL, INITRD = (11, 5, 3), (21, 5, 0), (22, 5, 0)      # inodo, dispositivo y generación


class Run:
    """Un núcleo de mentira: la memoria por bytes, los mapas y las funciones auxiliares que usan estos programas."""
    CTX, TASK, PTREGS, NAME, MM = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000

    def __init__(self, loginuid=UNSET, cg=UNIT_CG, nr=320, flags=0, uid=0, state=(0, 0, 0, 0, 0), now=NOW,
                 comm=b"kexec", segs=4, ses=UNSET, win=None, exe=KEXEC, kdump=None, start=START,
                 unit="kexec-load.service", level=2):
        self.mem, self.heap, self.now, self.cg, self.uid, self.comm = {}, 0x900000, now, cg, uid, comm
        self.tables = {STATE: {b"\0" * 4: struct.pack("<QQQQQ", *state)}, SEQ: {b"\0" * 4: b"\0" * 8},
                       WIN: {struct.pack("<II", *k): struct.pack("<Q", v) for k, v in (win or {}).items()},
                       KDUMP: dict(kdump or {}), EXES: {b.file_key(KEXEC[1], KEXEC[0], KEXEC[2]): b"\1\0\0\0"},
                       NAMES: {a.encode().ljust(28, b"\0"): b"\1\0\0\0" for a in kdoors.door_aliases()}}
        self.sizes = {STATE: (4, m.STATE_VALUE), LOG: (4, m.LOG_VALUE), REQS: (m.REQ_KEY, m.REQ_VALUE), SEQ: (4, 8),
                      WIN: (8, 8), KDUMP: (16, m.KDUMP_VALUE), EXES: (16, 4), NAMES: (28, 4),
                      DOORS: (m.REQ_KEY, m.REQ_VALUE)}
        self.where = {}
        self.put(self.TASK + 0x700, 4, loginuid)
        self.put(self.TASK + 0x704, 4, ses)
        self.put(self.TASK + IDENT["group_leader"], 8, self.TASK)
        self.put(self.TASK + IDENT["start"], 8, start * 10_000_000 + 1234)
        self.put(self.TASK + IDENT["mm"], 8, self.MM)
        self.put(self.MM + IDENT["exe_file"], 8, self.file(0x6000, exe))
        for at, name, size, v in ((self.TASK, "cgroups", 8, 0x8000), (0x8000, "dfl_cgrp", 8, 0x8100),
                                  (0x8100, "level", 4, level), (0x8100, "kn", 8, 0x8200), (0x8200, "name", 8, 0x8300)):
            self.put(at + OFF["unit"][name], size, v)
        for i, x in enumerate(unit.encode() + b"\0"):
            self.mem[0x8300 + i] = x
        self.put(self.PTREGS + REGS["nr"], 8, nr)
        self.put(self.PTREGS + REGS["load_segs"], 8, segs)
        for name in ("load_flags", "file_flags"):      # los de una llamada que no es ninguna de las dos, en los dos sitios
            if nr not in (246, 320) or (nr == 246) == (name == "load_flags"):
                self.put(self.PTREGS + REGS[name], 8, flags)

    def file(self, at, which):
        """Un fichero abierto (struct file, su inodo y su superbloque) en `at`."""
        for off, size, v in ((IDENT["f_inode"], 8, at + 0x100), (0x100 + IDENT["i_ino"], 8, which[0]),
                             (0x100 + IDENT["i_sb"], 8, at + 0x200), (0x100 + IDENT["i_generation"], 4, which[2]),
                             (0x200 + IDENT["s_dev"], 4, which[1])):
            self.put(at + off, size, v)
        return at

    def reading(self, which):
        """Lo que lee kernel_read_file: el fichero de su primer argumento."""
        self.put(self.CTX, 8, self.file(0x7000, which))
        return self

    def put(self, at, size, value):
        for i, x in enumerate((value & ((1 << 8 * size) - 1)).to_bytes(size, "little")):
            self.mem[at + i] = x
        base = at - at % 4096
        if base in self.where:                       # el valor de un mapa: lo escrito se queda en él
            fd, key = self.where[base]
            self.tables[fd][key] = self.raw(base, len(self.tables[fd][key]))

    def get(self, at, size):
        return int.from_bytes(self.raw(at, size), "little")

    def raw(self, at, size):
        return bytes(self.mem.get(at + i, 0) for i in range(size))

    def ask(self, what, arg=1):
        self.put(self.CTX + 8 * arg, 8, what)
        return self

    def alias(self, text):
        for i, x in enumerate(text.encode() + b"\0"):
            self.mem[self.NAME + i] = x
        return self.ask(self.NAME, 0)

    def helper(self, n, r):
        if n == b.HELPER_MAP_LOOKUP:
            fd, key = r[1][1], self.raw(r[2], self.sizes[r[1][1]][0])
            val = self.tables.get(fd, {}).get(key)
            if val is None:
                return 0
            at, self.heap = self.heap, self.heap + 4096
            for i, x in enumerate(val):
                self.mem[at + i] = x
            self.where[at] = (fd, key)
            return at
        if n == b.HELPER_MAP_UPDATE:
            k, v = self.sizes[r[1][1]]
            self.tables.setdefault(r[1][1], {})[self.raw(r[2], k)] = self.raw(r[3], v)
            return 0
        if n == b.HELPER_MAP_DELETE:
            self.tables[r[1][1]].pop(self.raw(r[2], self.sizes[r[1][1]][0]), None)
            return 0
        if n == m.HELPER_PROBE_READ_KERNEL_STR:
            for i in range(r[2]):                    # siempre acaba en cero, aunque no quepa entero
                self.mem[r[1] + i] = self.mem.get(r[3] + i, 0) if i < r[2] - 1 else 0
                if not self.mem[r[1] + i]:
                    break
            return 1
        if n == b.HELPER_COMM:
            for i, x in enumerate(self.comm.ljust(r[2], b"\0")):
                self.mem[r[1] + i] = x
            return 0
        return {b.HELPER_KTIME: self.now, b.HELPER_PID_TGID: 77 << 32 | 77, b.HELPER_UID_GID: self.uid,
                b.HELPER_ANCESTOR_CGROUP: self.cg if r[1] == 1 else 555, m.HELPER_CURRENT_TASK_BTF: self.TASK,
                m.HELPER_TASK_PT_REGS: self.PTREGS}[n]

    def run(self, prog):
        r, pc = [0] * 11, 0
        r[1], r[10] = self.CTX, 0x7FFF0000
        ins = [struct.unpack_from("<BBhi", prog, i) for i in range(0, len(prog), 8)]
        for _ in range(5000):
            op, regs, off, imm = ins[pc]
            d, s, pc = regs & 15, regs >> 4, pc + 1
            if op in (0xBF, 0xB7):
                r[d] = r[s] if op == 0xBF else imm & M64
            elif op in (0x07, 0x0F):
                r[d] = (r[d] + (imm if op == 0x07 else r[s])) & M64
            elif op == 0x57:
                r[d] &= imm & M64
            elif op in (0x47, 0x4F):
                r[d] |= imm & M64 if op == 0x47 else r[s]
            elif op == 0x7F:
                r[d] >>= r[s]
            elif op == 0x67:
                r[d] = r[d] << imm & M64
            elif op == 0x77:
                r[d] >>= imm
            elif op == 0x37:
                r[d] //= imm
            elif op in (0x79, 0x61):
                r[d] = self.get(r[s] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[d] + off, 8 if op == 0x7B else 4, r[s])
            elif op in (0x7A, 0x62):
                self.put(r[d] + off, 8 if op == 0x7A else 4, imm)
            elif op == 0xDB:
                self.put(r[d] + off, 8, self.get(r[d] + off, 8) + r[s])
            elif op == 0x18:
                r[d], pc = ("map", imm), pc + 1
            elif op in (0x05, 0x15, 0x55, 0x1D, 0x5D, 0x2D):
                pc += off if {0x05: lambda: True, 0x15: lambda: r[d] == imm & M64, 0x55: lambda: r[d] != imm & M64,
                              0x1D: lambda: r[d] == r[s], 0x5D: lambda: r[d] != r[s],
                              0x2D: lambda: r[d] > r[s]}[op]() else 0
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                return r[0] - (1 << 64) if r[0] >> 63 else r[0]
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")


def state(enforce=1, window=0, flags=m.BPF_F_ENFORCE | m.BPF_F_KEXEC, kdump=0, user_cg=USER_CG):
    return window, enforce, user_cg, flags, kdump


def decide(what=m.READING_KEXEC_IMAGE, hook="read", off=OFF, file=KERNEL, twice=False, **kw):
    """(¿negado?, decisión apuntada, clase apuntada) de una carga (con `twice`, de la segunda igual)."""
    k = Run(**kw)
    if hook == "read":
        k.reading(file)
    prog = m.load_program(hook, off, STATE, LOG, WIN, KDUMP, EXES)
    rc = k.ask(what, off["arg"][hook]).run(prog)
    if twice:
        k.tables.pop(LOG, None)
        rc = k.run(prog)
    got = k.tables.get(LOG) or {}
    if not got:
        return rc != 0, None, None
    _n, kind, dec = struct.unpack_from("<QQQ", next(iter(got.values())))
    return rc != 0, m.DECIDED[dec], m.KIND_NAME[kind & 0xFF]


SESSION = {"loginuid": 1000, "cg": USER_CG, "ses": 7}
OPEN = {"state": state(window=NOW + 1), "win": {(1000, 7): NOW + 1}}      # la ventana que abrió la sesión 7 de 1000


class Kexec(unittest.TestCase):
    def test_everyone_needs_the_window(self):
        """Una sesión, un servicio (o una unidad de systemd-run) y lo que está en el cgroup raíz: lo mismo para todos."""
        for who in (SESSION, {"loginuid": 1000}, {}, {"cg": 0}):
            for hook, nr in (("read", 320), ("load", 246)):
                with self.subTest(who=who, hook=hook):
                    self.assertEqual(decide(hook=hook, nr=nr, state=state(), **who), (True, "denied", "kexec"))

    def test_the_window_belongs_to_the_session_that_opened_it(self):
        """También lo que esa sesión movió de cgroup; nadie más: ni otra sesión de la misma persona, ni un servicio."""
        for hook, nr in (("read", 320), ("load", 246)):
            for who in (SESSION, {**SESSION, "cg": 0}, {**SESSION, "cg": UNIT_CG}):
                self.assertEqual(decide(hook=hook, nr=nr, **OPEN, **who), (False, "window", "kexec"))
            for who in ({**SESSION, "ses": 8}, {**SESSION, "loginuid": 1001}, {"loginuid": 1000}, {}, {"cg": 0}):
                with self.subTest(who=who, hook=hook):
                    self.assertEqual(decide(hook=hook, nr=nr, **OPEN, **who), (True, "denied", "kexec"))
        self.assertEqual(decide(state=state(window=NOW + 1), win={(1000, 7): NOW - 1}, **SESSION)[0], True)   # ya pasó
        self.assertEqual(decide(state=state(window=NOW + 1), **SESSION)[0], True)           # abierta sin sesión

    def test_a_module_too(self):
        self.assertEqual(decide(m.READING_MODULE, **OPEN, **SESSION), (False, "window", "module"))
        self.assertEqual(decide(m.READING_MODULE, **OPEN, **{**SESSION, "ses": 8}), (True, "denied", "module"))
        self.assertEqual(decide(m.READING_MODULE, **OPEN), (False, "allowed", "module"))     # un servicio, como siempre

    def test_a_kernel_without_audit_sessions(self):
        off = {**OFF, "sessionid": None}
        self.assertEqual(decide(off=off, state=state(window=NOW + 1), **SESSION), (False, "window", "kexec"))
        self.assertEqual(decide(off=off, state=state(window=NOW), **SESSION), (True, "denied", "kexec"))

    def test_the_initramfs_of_kexec_too(self):
        self.assertEqual(decide(m.READING_KEXEC_INITRAMFS, state=state()), (True, "denied", "kexec"))

    def test_without_self_protection_a_service_is_only_recorded(self):
        flags = m.BPF_F_ENFORCE
        self.assertEqual(decide(state=state(flags=flags)), (False, "allowed", "kexec"))
        self.assertEqual(decide(state=state(flags=flags), **SESSION), (True, "denied", "kexec"))

    def test_observing_nothing_is_refused(self):
        self.assertEqual(decide(state=state(enforce=0, flags=0)), (False, "allowed", "kexec"))
        self.assertEqual(decide(state=state(enforce=0, flags=0), **SESSION), (False, "observed", "kexec"))

    def test_modules_stay_as_they_were(self):
        for what in (m.READING_MODULE, m.READING_MODULE_COMPRESSED):
            self.assertEqual(decide(what, state=state()), (False, "allowed", "module"))          # un servicio
            self.assertEqual(decide(what, state=state(), cg=0), (False, None, None))             # el propio núcleo
            self.assertEqual(decide(what, state=state(), **SESSION), (True, "denied", "module"))
        self.assertEqual(decide(1, state=state(), **SESSION), (False, None, None))               # firmware


def checked(until=NOW + 1, window=0, start=START, pid=77):
    """Lo que el gate da al núcleo del kexec que comprobó."""
    return {b.ident_key(pid, start): struct.pack("<QQQQII", until, window, KERNEL[0], INITRD[0], KERNEL[1], INITRD[1])}


CALLS = ({"hook": "read", "nr": 320, "flags": m.KEXEC_FILE_ON_CRASH}, {"hook": "load", "nr": 246,
                                                                      "flags": m.KEXEC_ON_CRASH})


class CrashKernel(unittest.TestCase):
    def test_the_one_that_was_checked_loads_it(self):
        for kw in CALLS:
            with self.subTest(hook=kw["hook"]):
                self.assertEqual(decide(state=state(kdump=1), kdump=checked(), **kw), (False, "verified", "kdump"))
                self.assertEqual(decide(state=state(kdump=1), **kw), (True, "denied", "kdump"))     # sin comprobar
                for not_it in ({"start": START + 1}, {"pid": 78}, {"until": NOW}):
                    self.assertEqual(decide(state=state(kdump=1), kdump=checked(**not_it), **kw),
                                     (True, "denied", "kdump"))
                self.assertEqual(decide(state=state(kdump=1), kdump=checked(), exe=(12, 5, 3), **kw),
                                 (True, "denied", "kdump"))                    # ya corre otro ejecutable
                self.assertEqual(decide(state=state(kdump=1), kdump=checked(), exe=(11, 5, 4), **kw),
                                 (True, "denied", "kdump"))                    # el mismo inodo, reutilizado

    def test_where_it_comes_from_is_not_enough(self):
        """Ni el cgroup, ni no tener inicio de sesión, ni el momento: solo la identidad comprobada."""
        for who in ({}, {"cg": 0}, SESSION, {"cg": USER_CG}, {"loginuid": 1000}):
            for kw in CALLS:
                self.assertEqual(decide(state=state(kdump=1), **kw, **who), (True, "denied", "kdump"))

    def test_once_in_a_boot_unless_a_window_is_open(self):
        for kw in CALLS:
            self.assertEqual(decide(state=state(kdump=0), kdump=checked(), **kw), (True, "denied", "kdump"))
            self.assertEqual(decide(state=state(kdump=0), kdump=checked(window=1), **kw), (False, "verified", "kdump"))
            self.assertEqual(decide(**OPEN, **kw, **SESSION), (False, "window", "kdump"))      # quien abrió la ventana

    def test_the_files_the_kernel_reads_are_the_checked_ones(self):
        kw = {**CALLS[0], "state": state(kdump=1), "kdump": checked()}
        initrd = m.READING_KEXEC_INITRAMFS
        self.assertEqual(decide(initrd, file=INITRD, **kw), (False, "verified", "kdump"))
        for what, file in ((m.READING_KEXEC_IMAGE, INITRD), (initrd, KERNEL), (initrd, (22, 6, 0)),
                           (m.READING_KEXEC_IMAGE, (21, 6, 0))):
            self.assertEqual(decide(what, file=file, **kw), (True, "denied", "kdump"))

    def test_kexec_load_counts_once(self):
        """Con los ficheros leídos por el kernel (kernel e initramfs, dos lecturas), mientras dure el proceso."""
        kw = {"state": state(kdump=1), "twice": True}
        self.assertEqual(decide(kdump=checked(), **CALLS[1], **kw), (True, "denied", "kdump"))
        self.assertEqual(decide(kdump=checked(), **CALLS[0], **kw), (False, "verified", "kdump"))

    def test_only_the_crash_kernel(self):
        """Las banderas son las de la propia llamada: las de la otra, o una llamada que no es ninguna, no valen."""
        for hook, nr, flags in (("read", 320, 0), ("read", 320, m.KEXEC_ON_CRASH), ("load", 246, 0),
                                ("load", 246, m.KEXEC_FILE_ON_CRASH), ("load", 283, 3), ("load", 528, 3)):
            with self.subTest(hook=hook, nr=nr, flags=flags):
                self.assertEqual(decide(hook=hook, nr=nr, flags=flags, state=state(kdump=1), kdump=checked(window=1)),
                                 (True, "denied", "kexec"))

    def test_unloading_puts_no_code_in_the_kernel(self):
        """kexec_load sin segmentos: pasa siempre; el de volcado se apunta, con la autoprotección puesta."""
        for who in ({}, SESSION):
            kw = {"hook": "load", "nr": 246, "segs": 0, **who}
            self.assertEqual(decide(flags=0, state=state(), **kw), (False, None, None))
            self.assertEqual(decide(flags=m.KEXEC_ON_CRASH, state=state(), **kw), (False, "allowed", "kdump_unload"))
            self.assertEqual(decide(flags=m.KEXEC_ON_CRASH, state=state(flags=m.BPF_F_ENFORCE), **kw),
                             (False, None, None))
        self.assertEqual(decide(hook="read", nr=320, segs=0, state=state())[0], True)      # la otra no tiene segmentos

    def test_a_kernel_that_does_not_say_which(self):
        """Sin saber qué carga la llamada, solo la identidad comprobada."""
        off = {**OFF, "kexec": None}
        self.assertEqual(decide(off=off, state=state(kdump=1), kdump=checked()), (False, "verified", "kexec"))
        self.assertEqual(decide(off=off, state=state(kdump=1)), (True, "denied", "kexec"))

    def test_a_kernel_where_it_cannot_be_told(self):
        off = {**OFF, "ident": None}
        self.assertEqual(decide(off=off, state=state(kdump=1), kdump=checked(), **CALLS[0]), (True, "denied", "kdump"))
        self.assertEqual(decide(off=off, **OPEN, **CALLS[0], **SESSION), (False, "window", "kdump"))

    def test_what_the_kernel_says_of_the_crash_kernel(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        paths = (str(d / "loaded"), str(d / "size"))
        self.assertEqual(m.crash_kernel(paths), (None, False))
        for loaded, size, want in (("0", "0", (False, False)), ("0", "268435456", (False, True)),
                                   ("1", "268435456", (True, True))):
            (d / "loaded").write_text(loaded + "\n")
            (d / "size").write_text(size + "\n")
            self.assertEqual(m.crash_kernel(paths), want)


class KexecMemory(unittest.TestCase):
    """Nadie se engancha al kexec del paquete sin ventana."""

    def attach(self, mode=m.PTRACE_MODE_ATTACH, target=KEXEC, window=0, flags=m.BPF_F_ENFORCE | m.BPF_F_KEXEC):
        k = Run(state=state(window=window, flags=flags), exe=target)
        k.put(k.CTX, 8, k.TASK)
        rc = k.ask(mode).run(m.kexec_mem_program(OFF, STATE, EXES, LOG))
        got = k.tables.get(LOG)
        return rc != 0, m.KIND_NAME[struct.unpack_from("<QQ", next(iter(got.values())))[1] & 0xFF] if got else None

    def test_who_is_stopped(self):
        self.assertEqual(self.attach(), (True, "kexec_mem"))
        self.assertEqual(self.attach(mode=1), (False, None))                       # ps: leer su estado
        self.assertEqual(self.attach(target=(99, 5, 0)), (False, None))            # otro programa cualquiera
        self.assertEqual(self.attach(window=NOW + 1), (False, None))
        self.assertEqual(self.attach(flags=m.BPF_F_ENFORCE), (False, None))        # sin la autoprotección


class Regs(unittest.TestCase):
    class Btf:
        KIND_FUNC = 12
        fields = {"orig_ax": 120, "r10": 56, "r8": 72, "si": 104, "regs": 0, "syscallno": 280}

        def __init__(self, helper=True):
            self.helper = helper

        def find(self, _kind, _name):
            return 9 if self.helper else None

        def member(self, _struct, field):
            return self.fields.get(field)

    def test_each_architecture(self):
        self.assertEqual(m.kexec_regs(self.Btf(), "x86_64"),
                         {"nr": 120, "nr_size": 8, "load_nr": 246, "load_flags": 56, "load_segs": 104, "file_nr": 320,
                          "file_flags": 72})
        self.assertEqual(m.kexec_regs(self.Btf(), "aarch64"),
                         {"nr": 280, "nr_size": 4, "load_nr": 104, "load_flags": 24, "load_segs": 8, "file_nr": 294,
                          "file_flags": 32})
        self.assertIsNone(m.kexec_regs(self.Btf(), "riscv64"))
        self.assertIsNone(m.kexec_regs(self.Btf(helper=False), "x86_64"))


class Keeper(unittest.TestCase):
    """El gate: cuándo pide kexec la ventana a todos."""

    def sync(self, enabled, sg=None, guard="enforce", until=0.0):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.cfg = {"protect": {"enabled": enabled}, "modules": {"guard": guard}}
        k.sg, k.mod_unlocked_until, k.mg_why, k.events, k.extra_fds = sg, until, None, [], None
        k.lock = mock.MagicMock()
        k.mg = mock.Mock(own_fds=lambda: [], prog_ids=set())
        k._arx_fds = lambda: []
        with mock.patch.object(selfprotect, "arx_procs", lambda: {}), \
                mock.patch.object(selfprotect, "_publish_ids", lambda ids: None), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": cfg["protect"]["enabled"]}), \
                mock.patch.object(m, "user_slice_id", lambda: USER_CG):
            k._sync_modules()
        return k, k.mg.set.call_args

    def test_with_self_protection_on(self):
        self.assertTrue(self.sync(True)[1].kwargs["kexec"])
        self.assertFalse(self.sync(False)[1].kwargs["kexec"])

    def test_the_rule_is_whole_from_the_first_moment(self):
        """Al arrancar no se espera a nadie: sin kdump, sin el conjunto fijado o con kdump a medias, la regla es la misma. Lo
        que cambia es si queda la vez de este arranque."""
        for turn, loaded, left in ((True, False, True), (True, True, False), (False, False, False), (False, True, False)):
            with mock.patch.object(selfprotect.Keeper, "kdump_turn", lambda self, turn=turn: turn), \
                    mock.patch.object(m, "crash_kernel", lambda loaded=loaded: (loaded, True)), \
                    mock.patch.object(selfprotect.Keeper, "kdump_done") as done, \
                    mock.patch.object(time, "sleep", side_effect=AssertionError):
                got = self.sync(True)[1].kwargs
                self.assertEqual((got["kexec"], got["kdump"]), (True, left))
                self.assertEqual(done.called, turn and loaded)           # cargó antes de que el gate mirase: esa fue
                done.reset_mock()
                self.assertFalse(self.sync(False)[1].kwargs["kdump"])
                self.assertFalse(done.called)

    def test_editing_the_configuration_does_not_loosen_it(self):
        """Los programas de la autoprotección siguen puestos hasta que una cuenta la apaga: kexec, igual."""
        self.assertTrue(self.sync(False, sg=object())[1].kwargs["kexec"])

    def test_the_session_of_the_window_goes_to_the_kernel(self):
        k, call = self.sync(True)
        self.assertIsNone(call.kwargs["session"])
        k.mod_window = {"loginuid": 1000, "ses": 7}
        with mock.patch.object(selfprotect, "arx_procs", lambda: {}), \
                mock.patch.object(selfprotect, "_publish_ids", lambda ids: None), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": True}), \
                mock.patch.object(m, "user_slice_id", lambda: USER_CG):
            k._sync_modules()
        self.assertEqual(k.mg.set.call_args.kwargs["session"], (1000, 7))

    def test_the_state_the_kernel_reads(self):
        g = m.ModGuard.__new__(m.ModGuard)
        g.state_fd, g.win_fd, g.windows = STATE, WIN, {}
        with mock.patch.object(b, "map_update") as up, mock.patch.object(b, "map_delete") as gone:
            g.set(True, USER_CG, 5, now=1.0, kexec=True, kdump=True, session=(1000, 7))
            g.set(False, USER_CG, 0, now=2.0, kexec=True, session=(1000, 7))      # cerrada, y observando: nada se niega
        self.assertEqual([struct.unpack("<QQQQQ", c.args[2]) for c in up.call_args_list if c.args[0] == STATE],
                         [(5, 1, USER_CG, m.BPF_F_ENFORCE | m.BPF_F_KEXEC, 1), (0, 0, USER_CG, 0, 0)])
        key = struct.pack("<II", 1000, 7)
        self.assertEqual([c.args for c in up.call_args_list if c.args[0] == WIN], [(WIN, key, struct.pack("<Q", 5))])
        gone.assert_called_once_with(WIN, key)

    def test_what_the_kernel_already_knows_of_the_turn(self):
        g = m.ModGuard.__new__(m.ModGuard)
        g.state_fd, g.win_fd, g.windows = STATE, WIN, {}
        with mock.patch.object(b, "map_update") as up:
            for left in (True, False, True):
                g.set(True, USER_CG, 0, now=1.0, kexec=True, kdump=left)
                self.assertIs(g.kdump_left, left)
            up.side_effect = OSError(1, "x")
            with self.assertRaises(OSError):
                g.set(True, USER_CG, 0, now=1.0, kexec=True, kdump=False)
            self.assertTrue(g.kdump_left)                                # no se lo pudo decir

    def test_a_window_without_a_session_lets_nobody_load(self):
        g = m.ModGuard.__new__(m.ModGuard)
        g.state_fd, g.win_fd, g.windows = STATE, WIN, {}
        with mock.patch.object(b, "map_update") as up:
            for i, ses in enumerate((None, (None, None), (UNSET, 7), (1000, UNSET))):
                g.set(True, USER_CG, 5 + i, now=1.0, kexec=True, session=ses)
        self.assertEqual({c.args[0] for c in up.call_args_list}, {STATE})


class Status(_Gate):
    """Lo que contesta el gate y enseña `arx protect modules`."""

    def shown(self, kexec=True, requests=True, why=None):
        self.start()
        g = m.ModGuard.__new__(m.ModGuard)
        g.state_fd, g.bpf_hook, g.requests_on, g.requests_why = STATE, True, requests, why
        g.win_fd, g.windows, g.kdump_why, g.grant = WIN, {}, None, None
        with mock.patch.object(b, "map_update"):
            g.set(True, USER_CG, 0, kexec=kexec)
        self.k.mg = g
        self.addCleanup(setattr, self.k, "mg", None)
        out = io.StringIO()
        with mock.patch.object(selfprotect, "ask_gate", self.ask), contextlib.redirect_stdout(out):
            self.assertEqual(selfprotect.modules_cmd({}, mock.Mock(action="status", value=None)), 0)
        return out.getvalue()

    def test_who_needs_the_window_for_kexec(self):
        self.assertIn("con una ventana abierta para todos", self.shown())
        self.assertIn("con una ventana abierta desde una sesión", self.shown(kexec=False))

    def test_whether_the_requests_are_recorded(self):
        self.assertIn("quién hace que el núcleo cargue cada módulo", self.shown())
        self.assertIn("sin apuntar: BpfError: no", self.shown(requests=False, why="BpfError: no"))


class Told(unittest.TestCase):
    def ev(self, **kw):
        return {"action": "kernel_code", "pid": 42, "uid": 0, "comm": "kexec", "exe": "/usr/sbin/kexec",
                "decision": "denied", "kind": "kexec", **kw}

    def from_the_kernel(self, open_until=0, what=m.READING_KEXEC_IMAGE, ended=False, off=OFF, **kw):
        """Del programa del núcleo al aviso: lo que apuntó, leído por el gate (`ended`: su cgroup ya no está)."""
        k = Run(state=state(), **kw).reading(KERNEL)
        k.ask(what, 1).run(m.load_program("read", off, STATE, LOG, WIN, KDUMP, EXES))
        g = m.ModGuard.__new__(m.ModGuard)
        g.bpf_loads, g.requests_on, g.log_fd, g.denied_fd, g.seen_denied, g.off = False, False, LOG, 0, {}, OFF
        g.unlock_until_ns = open_until
        with mock.patch.object(b, "map_items", lambda fd, *a, **kw: dict(k.tables[LOG])), \
                mock.patch.object(b, "map_delete", lambda *a: None), \
                mock.patch.object(b, "drain_counts", lambda *a: {}), \
                mock.patch.object(m, "session_uid", lambda cg: None), \
                mock.patch.object(m, "unit_of", lambda cg: "kexec-load.service" if cg == 555 and not ended else ""):
            a, = g.attempts()
        return a, (m.findings([{"action": "kernel_code", **a}]) or [None])[0]

    def test_a_crash_kernel_while_arx_starts(self):
        """Negado, como a cualquier otra hora; se dice por qué y que su servicio se reinicia. Sin conseguirlo, se avisa."""
        e = {"action": "kernel_code", "kind": "kdump", "decision": "denied", "pid": 5, "comm": "kexec", "unit": "kdump.service"}
        for why, sev, text in (("early", "info", "aún estaba arrancando"), ("old", "high", "se actualizaron antes"), ("restart", "high", "no consiguió"),
                               ("late", "high", "no le dio tiempo"), (None, "high", "sin una ventana")):
            f, = m.findings([{**e, "why_not": why}])
            self.assertEqual((f["sev"], f["kind"]), (sev, "kernel_code_denied"))
            self.assertEqual("añade --kdump" in f["why"], why == "old")
            self.assertIn(text, f["detail"])

    def test_a_service_that_ended_keeps_its_name(self):
        """El que carga y acaba antes de que el gate lo lea (modprobe@.service, en cada arranque): el núcleo apuntó su
        nombre, y si está instalado en el servidor no es una unidad hecha para la ocasión."""
        roots = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, roots, True)
        (roots / "modprobe@.service").write_text("")
        (roots / "fsck@.service").write_text("")
        (roots / "one.mount").write_text("")
        old = m.short_lived.__defaults__
        self.addCleanup(setattr, m.short_lived, "__defaults__", old)
        m.short_lived.__defaults__ = (str(roots / "transient"), (str(roots),))

        def loaded(unit, level=2, **kw):
            a, f = self.from_the_kernel(what=m.READING_MODULE, comm=b"modprobe", ended=True, unit=unit, level=level, **kw)
            return a["unit"], f and f["sev"]
        self.assertEqual(loaded("modprobe@drm.service", 3), ("modprobe@drm.service", None))
        self.assertEqual(loaded("one.mount"), ("one.mount", None))
        for unit in ("job.service", "run-u7.service", "modprobe@drm.mount", "modprobe@.scope", "docker-0a.scope"):
            self.assertEqual(loaded(unit), (unit, "high"))
        self.assertEqual(loaded("modprobe@drm.service", 4), ("", "high"))      # dentro de otra unidad: no es la suya
        self.assertEqual(loaded("payload", 3), ("", "high"))
        cut = "fsck@" + "x" * 200 + ".service"
        self.assertEqual(loaded(cut, 3), (cut[:m.UNIT_NAME - 1], None))
        self.assertEqual(loaded("job" + cut), (("job" + cut)[:m.UNIT_NAME - 1], "high"))
        a, f = self.from_the_kernel(what=m.READING_MODULE, ended=True, off={**OFF, "unit": None})   # sin el nombre
        self.assertEqual((a["unit"], f["sev"]), ("", "high"))
        self.assertIn("un servicio que ya acabó", f["detail"])

    def test_the_kernel_records_whole_events(self):
        k = Run(state=state(), comm=b"modprobe").ask(m.READING_MODULE)
        for k.now in (NOW, NOW + 5_000_000_000):
            k.run(m.load_program("read", OFF, STATE, LOG, WIN, KDUMP, EXES))
        (v,) = k.tables[LOG].values()
        self.assertEqual(len(v), m.LOG_VALUE)
        self.assertEqual(struct.unpack_from("<QQQQQ", v), (2, m.KIND_MODULE | 1 << 8, 0, 0, 555))
        self.assertEqual((v[40:56].rstrip(b"\0"), v[56], v[64:m.LOG_WHEN].rstrip(b"\0")), (b"modprobe", 2, b"kexec-load.service"))
        self.assertEqual(struct.unpack_from("<Q", v, m.LOG_WHEN), (NOW,))      # la primera vez, no la última
        self.assertEqual(self.from_the_kernel()[0]["first"], NOW / 1e9)

    def test_a_service_made_for_the_occasion(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        for n in ("job.service", "docker-0a.scope"):
            (d / n).write_text("")
        self.assertTrue(m.short_lived("job.service", False, str(d)))
        self.assertTrue(m.short_lived("system.slice/run-u3.service", False, str(d)))
        self.assertFalse(m.short_lived("docker-0a.scope", False, str(d)))      # el de cada contenedor
        self.assertFalse(m.short_lived("web.service", False, str(d)))
        self.assertTrue(m.short_lived("web.service", True, str(d), (str(d / "none"),)))

    def test_the_unit_that_goes_on_is_named_by_its_cgroup(self):
        """El nombre que apuntó el núcleo vale solo si su cgroup ya no está."""
        v = struct.pack("<QQ", 0, 0) + b"\0" * 40 + struct.pack("<Q", 2) + b"ended.service".ljust(m.UNIT_NAME, b"\0")
        for alive, unit in (("web.service", "web.service"), ("", "ended.service"), (None, None)):
            with mock.patch.object(m, "unit_of", lambda cg, alive=alive: alive):
                self.assertEqual(m._from_unit(7, v)[0], unit)

    def test_the_program_the_kernel_saw(self):
        """Lo que apuntó el núcleo manda, también si ya no se puede nombrar: el pid puede ser de otro."""
        with mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/bin/otro"):
            self.assertIsNone(selfprotect._asker_exe({"pid": 9, "exe": None}))
            self.assertEqual(selfprotect._asker_exe({"pid": 9, "exe": "/usr/sbin/kexec"}), "/usr/sbin/kexec")
            self.assertEqual(selfprotect._asker_exe({"pid": 9}), "/usr/bin/otro")

    def test_different_things_are_different_alerts(self):
        """Lo que se dijo una vez no calla lo siguiente cuando es otra cosa."""
        def key(**kw):
            return m.findings([self.ev(**{"unit": "kdump.service", "kind": "kdump", **kw})])[0]["fp_key"]
        keys = [key(), key(why_not="turn"), key(why_not="conf"), key(why_not="conf", what="/etc/kdump.conf"),
                key(why_not="conf", what="/etc/sysconfig/kdump"), key(why_not="unit"), key(window="other"),
                key(kind="kexec"), key(kind="kexec", window="other"), key(kind="kdump_unload", decision="allowed", at=5),
                key(kind="kdump_unload", decision="allowed", at=5, window="open"),
                key(kind="kdump_unload", decision="allowed", at=5, unit="cron.service"),
                key(kind="kdump_unload", decision="allowed", at=5, unit=None, session_uid=1000)]
        self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual(key(), key())

    def test_a_refused_service_is_named(self):
        a, f = self.from_the_kernel()
        self.assertEqual((a["kind"], a["decision"], a["unit"], a["typed"]), ("kexec", "denied", "kexec-load.service", True))
        self.assertNotIn("window", a)
        self.assertEqual(f["sev"], "crit")
        self.assertIn("kexec-load.service", f["detail"])
        a, _f = self.from_the_kernel(open_until=1 << 62)                    # había una ventana, y no era la suya
        self.assertEqual(a["window"], "other")

    def test_who_from_where_and_how_to_do_it(self):
        f = m.findings([self.ev(unit="kexec-load.service", user="root")])[0]
        self.assertEqual((f["sev"], f["kind"]), ("crit", "kernel_code_denied"))
        self.assertIn("kexec-load.service", f["detail"])
        self.assertIn("arx protect modules unlock", f["why"])
        self.assertIn("systemctl kexec", f["why"])
        self.assertNotIn("user", f["target"])                              # un servicio de root no es una cuenta
        f = m.findings([self.ev(unit="", session_uid=1000, user="ana")])[0]
        self.assertIn("una sesión de ana", f["detail"])
        self.assertEqual(intrusion.actor_of(f)[0], "ana")

    def test_the_crash_kernel_says_how_to_reload_it(self):
        for loaded, words in (("1", "sigue el que estaba"), ("0", "no guardará el volcado")):
            with mock.patch.object(m, "_first_line", lambda path: loaded):
                f = m.findings([self.ev(kind="kdump", unit="kdump-tools.service")])[0]
            self.assertIn(words, f["detail"])
        self.assertEqual((f["sev"], f["kind"]), ("high", "kernel_code_denied"))
        self.assertIn("kdump-tools", f["why"])

    def test_the_crash_kernel_says_why_it_was_not_recognized(self):
        def told(code, what=""):
            return m.findings([self.ev(kind="kdump", unit="kdump.service", why_not=code, what=what)])[0]
        for code, sev, word, accept in (("initrd", "crit", "/boot/i.img", True), ("conf", "high", "/etc/kdump.conf", True),
                                        ("turn", "high", "ya se había cargado", False), ("pending", "info", "la firma de la distribución", False),
                                        ("unsigned", "high", "kexec-tools", True), ("cmdline", "high", "init=/x", False)):
            f = told(code, word if "/" in word or "-" in word else "")
            self.assertEqual(f["sev"], sev)
            self.assertIn(word, f["detail"])
            self.assertEqual("--kdump" in f["why"], accept)
        for code in ("late", "gone", "traced", "maps", "script", "env", "unit", "unitfile", "option", "kernel",
                     "kernel_changed", "writing", "state", "unsigned", "pending"):
            self.assertIn(m.kdump_why(code, "XX"), told(code, "XX")["detail"])
        self.assertIsNone(m.kdump_why(None))

    def test_the_window_was_not_its_own(self):
        for kind in ("kexec", "kdump", "module"):
            f = m.findings([self.ev(kind=kind, unit="a.service", window="other")])[0]
            self.assertIn("es de otra sesión", f["why"])
            self.assertNotIn("sin una ventana abierta", f["detail"])
            self.assertEqual(kind != "module", "una ventana que no es la suya" in f["detail"])
            f = m.findings([self.ev(kind=kind, unit="a.service", window="none")])[0]
            self.assertIn("no se abrió desde una sesión", f["why"])
            self.assertNotIn("sin una ventana abierta", f["detail"])

    def test_a_recognized_crash_kernel_is_always_told(self):
        f = m.findings([self.ev(kind="kdump", decision="verified", unit="", kdump_unit="kdump.service",
                                kdump_exe="/usr/sbin/kexec", kernel="/boot/vmlinuz-6", initrd="/boot/i.img")])[0]
        self.assertEqual((f["sev"], f["kind"]), ("info", "kernel_code_load"))
        for word in ("kdump.service", "/usr/sbin/kexec", "/boot/vmlinuz-6", "/boot/i.img"):
            self.assertIn(word, f["detail"])

    def test_unloading_the_crash_kernel(self):
        def told(**kw):
            return m.findings([self.ev(kind="kdump_unload", decision="allowed", unit="cron.service", **kw)])
        self.assertEqual((told()[0]["sev"], told()[0]["kind"]), ("high", "kernel_code_load"))
        self.assertIn("cron.service", told()[0]["detail"])
        self.assertEqual(told(window="open")[0]["sev"], "info")
        self.assertEqual(told(shutdown=True), [])
        f, = told(window="again")
        self.assertEqual(f["sev"], "info")
        self.assertIn("lo cargó de nuevo", f["detail"])
        self.assertIn("se descargó", told(pid=None)[0]["detail"])

    def test_attaching_to_kexec(self):
        f = m.findings([self.ev(kind="kexec_mem", session_uid=1000, user="ana", n=2)])[0]
        self.assertEqual((f["sev"], f["kind"]), ("crit", "kernel_code_denied"))
        self.assertIn("una sesión de ana", f["detail"])

    def test_without_self_protection_it_is_told_anyway(self):
        f = m.findings([self.ev(decision="allowed", unit="web.service", typed=True)])[0]
        self.assertEqual((f["sev"], f["kind"]), ("high", "kernel_code_load"))
        self.assertIn("web.service", f["detail"])

    def test_kdump_without_self_protection(self):
        """Se dice siempre: el de la unidad de kdump, sin alarma; su unidad (oneshot) puede no tener ya cgroup."""
        def told(loaded="0", **kw):
            with mock.patch.object(m, "_first_line", lambda path: loaded):
                return [f["sev"] for f in m.findings([self.ev(decision="allowed", **kw)])]
        self.assertEqual(told(kind="kdump", unit="kdump-tools.service", typed=True), ["info"])
        self.assertEqual(told(kind="kdump", unit="", typed=True), ["info"])
        self.assertEqual(told(kind="kdump", unit="run-u7.service", typed=True), ["high"])
        self.assertEqual(told(kind="kexec", unit="", typed=False), ["info"])
        self.assertEqual(told(kind="kexec", unit="", typed=False, loaded="1"), ["high"])      # quedó uno para reiniciar
        self.assertEqual(told(kind="kexec", unit="", typed=True), ["high"])
        self.assertEqual(told(kind="module", unit="", short=True), ["high"])

    def test_the_unit_in_any_slice(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        ids = {}
        for rel in ("system.slice/web.service", "arx.slice/arx.service", "machine.slice/vm.scope", "docker/abc",
                    "user.slice/user-1000.slice"):
            (d / rel).mkdir(parents=True)
            ids[rel] = (d / rel).stat().st_ino
        self.assertEqual(m.unit_of(ids["system.slice/web.service"], str(d)), "web.service")
        self.assertEqual(m.unit_of(ids["arx.slice/arx.service"], str(d)), "arx.service")
        self.assertEqual(m.unit_of(ids["machine.slice/vm.scope"], str(d)), "machine.slice/vm.scope")
        self.assertEqual(m.unit_of(ids["docker/abc"], str(d)), "docker/abc")
        self.assertIsNone(m.unit_of(ids["user.slice/user-1000.slice"], str(d)))
        self.assertEqual(m.unit_of(1, str(d)), "")                         # ya no existe
        self.assertIsNone(m.unit_of(0, str(d)))
        f = m.findings([self.ev(kind="module", decision="allowed", unit="machine.slice/run-u3.service", short=True)])
        self.assertEqual(f[0]["sev"], "high")
        self.assertIn("machine.slice/run-u3.service", f[0]["detail"])

    def test_a_unit_found_before_is_asked_where_it_was(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(m._unit_at, clear=True)
        p.start()
        self.addCleanup(p.stop)
        web, user = d / "system.slice/web.service", d / "user.slice/user-1000.slice"
        web.mkdir(parents=True)
        user.mkdir(parents=True)
        cg, person = web.stat().st_ino, user.stat().st_ino
        self.assertEqual((m.unit_of(cg, str(d)), m.unit_of(person, str(d))), ("web.service", None))
        with mock.patch.object(m.os, "listdir", side_effect=AssertionError("no hace falta")), \
                mock.patch.object(m.os, "scandir", side_effect=AssertionError("no hace falta")):
            self.assertEqual((m.unit_of(cg, str(d)), m.unit_of(person, str(d))), ("web.service", None))
        web.rename(d / "system.slice/other.service")                       # con otro nombre: se busca de nuevo
        self.assertEqual(m.unit_of(cg, str(d)), "other.service")
        web.mkdir()                                                        # y el nombre de antes es de otra
        self.assertEqual((m.unit_of(cg, str(d)), m.unit_of(web.stat().st_ino, str(d))), ("other.service", "web.service"))
        (d / "system.slice/other.service").rmdir()
        self.assertEqual(m.unit_of(cg, str(d)), "")
        self.assertNotIn((str(d), cg), m._unit_at)
        m._unit_at.clear()
        with mock.patch.object(m, "UNITS_KEPT", 1):
            m.unit_of(web.stat().st_ino, str(d))
            m.unit_of(person, str(d))
            self.assertEqual(len(m._unit_at), 1)

    def test_two_units_are_two_alerts(self):
        fps = {m.findings([self.ev(unit=u)])[0]["fp_key"] for u in ("a.service", "b.service")}
        self.assertEqual(len(fps), 2)


class Requests(unittest.TestCase):
    """kernel_module_request: solo apunta."""

    def ask(self, alias, **kw):
        k = Run(comm=b"python3", **kw).alias(alias)
        self.assertEqual(k.run(m.request_program(OFF, REQS, SEQ, NAMES, DOORS)), 0)
        return k

    def test_who_asked_for_what(self):
        k = self.ask("net-pf-21", uid=33, loginuid=UNSET)
        (key, val), = k.tables[REQS].items()
        self.assertEqual(struct.unpack_from("<I", key)[0], 77)
        self.assertEqual(key[4:], b"net-pf-21".ljust(28, b"\0"))
        self.assertEqual(struct.unpack_from("<QQQQQ", val), (1, NOW, 33, UNSET, 555))
        self.assertEqual(val[40:56], b"python3".ljust(16, b"\0"))
        self.assertEqual(val[56:].split(b"\0")[0], b"net-pf-21")
        self.assertEqual(struct.unpack_from("<QII", val, m.REQ_EXE), KEXEC)        # el fichero que ejecuta
        self.assertEqual(k.tables[SEQ][b"\0" * 4], struct.pack("<Q", 1))

    def test_what_is_not_recorded(self):
        for alias, uid, there in (("binfmt-464c", 33, False), ("netdev-eth9", 0, False), ("netdev-eth9", 33, True),
                                  ("fs-udf", 0, True)):
            with self.subTest(alias=alias, uid=uid):
                self.assertEqual(REQS in self.ask(alias, uid=uid).tables, there)

    def test_the_doors_have_their_own_place(self):
        """Los de kdoors no comparten mapa con lo que se pida a la vez: un mapa lleno de otros alias no los echa."""
        for alias in ("net-pf-38", "algif-aead", "algif-skcipher", "net-pf-33", "xfrm-type-10-50", "ebt_snat", "esp4"):
            k = self.ask(alias, uid=33)
            self.assertNotIn(REQS, k.tables)
            (key, val), = k.tables[DOORS].items()
            self.assertEqual((key[4:].rstrip(b"\0"), struct.unpack_from("<Q", val)[0]), (alias.encode(), 1))
            self.assertEqual(k.tables[SEQ][b"\0" * 4], struct.pack("<Q", 1))
            k.run(m.request_program(OFF, REQS, SEQ, NAMES, DOORS))
            self.assertEqual(struct.unpack_from("<Q", next(iter(k.tables[DOORS].values())))[0], 2)
        for alias in ("net-pf-380", "algif-aead2", "algif-", "xfrm-type-2-51"):
            self.assertNotIn(DOORS, self.ask(alias, uid=33).tables)

    def test_every_door_fits(self):
        names = kdoors.door_aliases()
        self.assertLessEqual(len(names), m.REQ_NAMES)
        self.assertLess(max(map(len, names)), m.REQ_KEY - 4)
        for door in kdoors.DOORS.values():
            self.assertTrue(set(door.modules) <= names)

    def test_without_the_executable_or_the_session(self):
        """En un núcleo que no los deja leer desde ahí, se apunta lo demás."""
        tried = []

        def load(prog, *a, **_kw):
            tried.append(prog)
            if len(tried) < 3:
                raise b.BpfError(13, "no")
            return 40, ""
        g = m.ModGuard.__new__(m.ModGuard)
        g.off, g.reqs_fd, g.doors_fd, g.seq_fd = {**OFF, "hooks": {"request": 1}}, REQS, DOORS, SEQ
        with mock.patch.object(b, "prog_load", load):
            self.assertEqual(g._load_requests(NAMES), 40)
        k = Run(uid=33, comm=b"x", loginuid=1000).alias("net-pf-21")
        k.run(tried[2])
        val, = k.tables[REQS].values()
        self.assertEqual(struct.unpack_from("<QQQQQ", val), (1, NOW, 33, UNSET, 555))
        self.assertEqual(struct.unpack_from("<QII", val, m.REQ_EXE), (0, 0, 0))
        tried.clear()
        with mock.patch.object(b, "prog_load", mock.Mock(side_effect=b.BpfError(13, "no"))), self.assertRaises(b.BpfError):
            g._load_requests(NAMES)

    def test_whose_executable(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "77"))
            os.makedirs(os.path.join(d, "self", "fd"))
            real = os.path.join(d, "php")
            Path(real).write_text("x")
            os.symlink(real, os.path.join(d, "77", "exe"))
            st = os.stat(real)
            with mock.patch.object(b, "kernel_dev_of", lambda fd, dev=None: 5), \
                    mock.patch.object(m.os, "readlink", lambda p: real):
                self.assertEqual(m.running_exe(77, st.st_ino, 5, d), real)
                for pid, ino, dev in ((77, st.st_ino + 1, 5), (77, st.st_ino, 6), (78, st.st_ino, 5), (77, 0, 5)):
                    self.assertIsNone(m.running_exe(pid, ino, dev, d))
                with mock.patch("arx.modules.fusefence.fd_risky", lambda fd, pid=None: True), \
                        mock.patch.object(m.os, "fstat", mock.Mock(side_effect=AssertionError)):
                    self.assertIsNone(m.running_exe(77, st.st_ino, 5, d))       # el FUSE de alguien: no se le pregunta

    def guard(self, rows):
        g = m.ModGuard.__new__(m.ModGuard)
        g.requests_on, g.reqs_fd, g.doors_fd, g.asked, g.asked_under = True, REQS, DOORS, {}, None
        items = {REQS: {}, DOORS: {}}
        for uid, alias in rows:
            k = Run(uid=uid, comm=b"x").alias(alias)
            k.run(m.request_program(OFF, REQS, SEQ, NAMES, DOORS))
            for fd in items:
                items[fd].update(k.tables.get(fd) or {})
        for p in (mock.patch.object(b, "map_items", lambda fd, *a, **k: dict(items[fd])),
                  mock.patch.object(m, "running_exe", lambda pid, ino, dev: f"/x/{pid}-{ino}-{dev}"),
                  mock.patch.object(b, "map_delete", lambda *a: None),
                  mock.patch.object(m, "session_uid", lambda cg: None),
                  mock.patch.object(m, "unit_of", lambda cg: "web.service")):
            p.start()
            self.addCleanup(p.stop)
        return g

    def test_once_an_hour(self):
        g = self.guard([(33, "net-pf-21")])
        self.assertEqual([(e["alias"], e["uid"], e["unit"], e["kind"]) for e in g.requests(now=0.0)],
                         [("net-pf-21", 33, "web.service", "module_request")])
        self.assertEqual(g.requests(now=100.0), [])
        self.assertEqual(len(g.requests(now=m.REQ_AGAIN_S + 1)), 1)

    def test_asked_again_under_other_modprobe_rules(self):
        self.assertEqual(m.MODPROBE_D, os.path.dirname(kdoors.DROPIN))
        g = self.guard([(33, "algif-aead")])
        with tempfile.TemporaryDirectory() as d, mock.patch.object(m, "MODPROBE_D", d):
            os.utime(d, ns=(1, 1))
            self.assertEqual(len(g.requests(now=0.0)), 1)
            self.assertEqual(g.requests(now=10.0), [])                  # la misma respuesta: una vez por hora
            os.utime(d, ns=(2, 2))                                      # se puso o se quitó una regla
            self.assertEqual([e["alias"] for e in g.requests(now=20.0)], ["algif-aead"])
            self.assertEqual(g.requests(now=30.0), [])

    def test_many_at_once_do_not_hide_a_protocol(self):
        g = self.guard([(33, f"crypto-{i:03}") for i in range(m.REQ_BATCH + 20)] + [(33, "net-pf-21")])
        got = g.requests(now=0.0)
        self.assertEqual(got[0]["alias"], "net-pf-21")
        self.assertEqual(len(got), m.REQ_BATCH + 1)
        self.assertEqual((got[-1]["alias"], got[-1]["n"]), (None, 21))
        self.assertEqual({e["exe"] for e in got}, {f"/x/77-{KEXEC[0]}-{KEXEC[1]}"})

    def test_the_kernel_and_a_service_do_not_share_their_share(self):
        """Los hilos del núcleo también son uid 0: su ráfaga va aparte. La de una cuenta es una, esté donde esté."""
        rows = [f"crypto-{i:03}" for i in range(m.REQ_BATCH + 5)]
        for uid, want in ((0, [(None, 5, 1), ("crypto-zz1", 1, 9)]), (33, [(None, 6, 1)])):
            g = self.guard([(uid, alias) for alias in (*rows, "crypto-zz1")])
            items = {k: v[:32] + struct.pack("<Q", 9 if b"zz1" in v else 1) + v[40:] for k, v in b.map_items(REQS).items()}
            with self.subTest(uid), mock.patch.object(b, "map_items", lambda fd, *a, **k: dict(items) if fd == REQS else {}), \
                    mock.patch.object(m, "unit_of", lambda cg: cg):
                got = [(e["alias"], e["n"], e["unit"]) for e in g.requests(now=0.0)]
            self.assertCountEqual([e for e in got if e[0] not in rows], want)

    def test_many_at_once_do_not_hide_a_door(self):
        g = self.guard([(33, f"net-pf-{i}") for i in range(100, 100 + m.REQ_BATCH + 9)] + [(33, "ebt_snat"), (33, "esp6")])
        got = g.requests(now=0.0)
        self.assertEqual([e["alias"] for e in got[:2]], ["ebt_snat", "esp6"])
        self.assertEqual(len(got), 2 + m.REQ_BATCH + 1)                 # no gastan el cupo de lo demás
        self.assertEqual((got[-1]["alias"], got[-1]["n"]), (None, 9))


if __name__ == "__main__":
    unittest.main()

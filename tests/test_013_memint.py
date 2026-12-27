"""0.1.3 · memint: el código y las bibliotecas de un servicio en marcha, frente a sus ficheros y paquetes.

Sin Linux: ELF mínimos y un /proc de prueba (maps, mem, pagemap y map_files), para lo que el enlazador y el sistema hacen
con el código y las tablas de saltos. Con Linux, además, el propio intérprete de la prueba.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import mmap  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import locale_es  # noqa: E402
from arx.modules import memint, pkgtx, provenance, smbprobe  # noqa: E402

PAGE = 4096
TEXT_AT, DATA_AT = 0x2000, 0x4000     # dónde quedan el código y la GOT de cada ELF de prueba
SIZE = 0x5000
FUNC, IFUNC, OBJECT, NOTYPE = memint.FUNC, memint.IFUNC, memint.OBJECT, memint.NOTYPE


def build_elf(imports=(), exports=(), machine=memint.X86_64, gnu=True, irelative=0, lazy=0, code=b"", extra_dyn=(),
              etype=memint.ET_DYN):
    """Un ELF64 con tres segmentos (tablas, código y datos). `imports` y `exports` son nombres o (nombre, tipo): un hueco
    por import, y 16 bytes de código por export. Devuelve (bytes, {import: dirección del hueco}, {export: dirección})."""
    imports = [(n, FUNC) if isinstance(n, str) else n for n in imports]
    exports = [(n, FUNC) if isinstance(n, str) else n for n in exports]
    if gnu:   # la tabla de GNU va por cubos: aquí, dos
        exports.sort(key=lambda e: memint.gnu_hash(e[0].encode()) % 2)
    strtab, names = b"\0", {}
    for n, _k in imports + exports:
        names[n] = len(strtab)
        strtab += n.encode() + b"\0"
    out = bytearray(SIZE)
    text = {n: TEXT_AT + 0x100 + 16 * i for i, (n, _k) in enumerate(exports)}
    syms = [b"\0" * 24] + [struct.pack("<IBBHQQ", names[n], 16 | k, 0, 0, 0, 0) for n, k in imports] + \
        [struct.pack("<IBBHQQ", names[n], 16 | k, 0, 1, text[n], 16) for n, k in exports]
    first = 1 + len(imports)
    if gnu:
        hashes = [memint.gnu_hash(n.encode()) for n, _k in exports]
        buckets = [next((first + i for i, h in enumerate(hashes) if h % 2 == b), 0) for b in (0, 1)]
        chain = [(h & ~1) | (i + 1 == len(hashes) or hashes[i + 1] % 2 != h % 2) for i, h in enumerate(hashes)]
        table = struct.pack("<IIIIQ2I", 2, first, 1, 0, 0, *buckets) + struct.pack(f"<{len(chain)}I", *chain)
    else:   # la de System V, con un solo cubo: una cadena con todos
        n = len(syms)
        table = struct.pack("<III", 1, n, 1 if n > 1 else 0) + struct.pack(f"<{n}I", 0, *[(i + 1) % n for i in range(1, n)])
    at_sym, at_str, at_hash, at_rela, at_dyn = 0x200, 0x600, 0x900, 0xB00, 0xE00
    jump, _glob, irel = memint.RELOCS[machine]
    slots, rela = {}, b""
    for i, (n, _k) in enumerate(imports):
        slots[n] = DATA_AT + 8 * i
        rela += struct.pack("<QQq", slots[n], (1 + i) << 32 | jump, 0)
        out[slots[n]:slots[n] + 8] = struct.pack("<Q", lazy)
    if irelative:
        slots["*"] = DATA_AT + 8 * len(imports)
        rela += struct.pack("<QQq", slots["*"], irel, irelative)
    dt = memint.DT
    dyn = [(dt["STRTAB"], at_str), (dt["STRSZ"], len(strtab)), (dt["SYMTAB"], at_sym), (dt["JMPREL"], at_rela),
           (dt["PLTRELSZ"], len(rela)), (dt["GNU_HASH" if gnu else "HASH"], at_hash), *extra_dyn, (0, 0)]
    out[0:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIQQQIHHHHHH", out, 16, etype, machine, 1, 0, 64, 0, 0, 64, 56, 4, 0, 0, 0)
    for i, (kind, flags, at, n) in enumerate(((1, 4, 0, 0x1000), (1, 5, TEXT_AT, 0x2000), (1, 6, DATA_AT, 0x1000),
                                              (2, 4, at_dyn, 16 * len(dyn)))):
        struct.pack_into("<IIQQQQQQ", out, 64 + 56 * i, kind, flags, at, at, at, n, n, PAGE)
    for at, raw in ((at_sym, b"".join(syms)), (at_str, strtab), (at_hash, table), (at_rela, rela),
                    (at_dyn, b"".join(struct.pack("<qQ", *d) for d in dyn))):
        out[at:at + len(raw)] = raw
    out[TEXT_AT:DATA_AT] = b"\x90" * 0x2000
    out[TEXT_AT:TEXT_AT + len(code)] = code
    return bytes(out), slots, text


class Process:
    """El /proc de un proceso con esos ELF cargados: {ruta: (bytes, base)}."""

    def __init__(self, case, libs, vdso=0):
        self.root = os.path.realpath(tempfile.mkdtemp())
        case.addCleanup(shutil.rmtree, self.root, True)
        self.dir = f"{self.root}/1"
        os.makedirs(f"{self.dir}/map_files")
        lines = []
        self.mem, self.own = open(f"{self.dir}/mem", "w+b"), open(f"{self.dir}/pagemap", "w+b")
        case.addCleanup(self.mem.close)
        case.addCleanup(self.own.close)
        self.files = {}
        for ino, (path, (data, base)) in enumerate(libs.items(), 100):
            self.files[path] = f"{self.root}/{ino}"
            with open(self.files[path], "wb") as f:
                f.write(data)
            os.utime(self.files[path], (1000, 1000))
            for lo, n, perms in ((0, 0x1000, "r--p"), (TEXT_AT, 0x2000, "r-xp"), (DATA_AT, 0x1000, "rw-p")):
                rng = f"{base + lo:x}-{base + lo + n:x}"
                lines.append((base + lo, f"{rng} {perms} {lo:08x} 08:01 {ino} {path}"))
                os.symlink(self.files[path], f"{self.dir}/map_files/{rng}")
                self.write(base + lo, data[lo:lo + n])
                self.pages(base + lo, n, own=perms[1] == "w")
        if vdso:
            lines.append((vdso, f"{vdso:x}-{vdso + PAGE:x} r-xp 00000000 00:00 0 [vdso]"))
            self.write(vdso, b"\x90" * PAGE)
        self.lines = lines
        self.save()

    def save(self):
        with open(f"{self.dir}/maps", "w") as f:
            f.write("".join(text + "\n" for _at, text in sorted(self.lines)))

    def write(self, at, raw):
        self.mem.seek(at)
        self.mem.write(raw)
        self.mem.flush()

    def pages(self, at, n, own):
        """Lo que dice pagemap: página propia del proceso, o de la caché de su fichero."""
        self.own.seek(at // PAGE * 8)
        self.own.write(struct.pack("<Q", (1 << 63) | (0 if own else 1 << 61)) * (n // PAGE))
        self.own.flush()

    def slot(self, at, to):
        self.write(at, struct.pack("<Q", to))


class Case(unittest.TestCase):
    MAIN, LIB, OTHER = "/usr/sbin/sshd", "/usr/lib/libone.so.1", "/usr/lib/libtwo.so.2"
    B0, B1, B2, VDSO = 0x400000, 0x1000000, 0x2000000, 0x3000000

    def setUp(self):
        memint.reset()
        self.addCleanup(memint.reset)

    def examine(self, p, exe=MAIN, **kw):
        with mock.patch.object(memint, "PROC", p.root), mock.patch.object(memint, "_page", lambda: PAGE), \
                mock.patch.object(memint, "_exe", lambda pid: exe), \
                mock.patch.object(memint.platform, "machine", lambda: "none"):
            return memint.examine(1, **kw)

    def clean(self, p):
        self.assertEqual(self.examine(p), ([], True))


class WhatTheLinkerDoes(Case):
    def pair(self, machine=memint.X86_64, gnu=True, kind=FUNC, asked=FUNC, lazy=0):
        main, slots, _ = build_elf(imports=(("work", asked), "rest"), machine=machine, lazy=lazy)
        lib, _, text = build_elf(exports=(("work", kind), "rest", "spare"), machine=machine, gnu=gnu)
        p = Process(self, {self.MAIN: (main, self.B0), self.LIB: (lib, self.B1)}, vdso=self.VDSO)
        if not lazy:
            for n in ("work", "rest"):
                p.slot(self.B0 + slots[n], self.B1 + text[n])
        return p, slots, text

    def test_a_function_resolved_in_the_library_that_has_it(self):
        for machine in (memint.X86_64, memint.AARCH64):
            for gnu in (True, False):
                with self.subTest(machine=machine, gnu=gnu):
                    memint.reset()
                    self.clean(self.pair(machine, gnu)[0])

    def test_not_resolved_yet(self):
        p, _, _ = self.pair(lazy=TEXT_AT + 0x10)
        self.clean(p)                                          # el valor del fichero, sin mover
        for n in (0, 8):
            p.slot(self.B0 + DATA_AT + n, self.B0 + TEXT_AT + 0x10)
        self.clean(p)                                          # o desplazado a donde está el objeto

    def test_an_implementation_chosen_at_run_time(self):
        p, slots, text = self.pair(kind=IFUNC)
        p.slot(self.B0 + slots["work"], self.B1 + text["spare"] + 4)   # dentro de la misma biblioteca
        self.clean(p)
        p.slot(self.B0 + slots["work"], self.VDSO + 0x40)              # o en el vDSO
        self.clean(p)

    def test_the_choice_of_an_object_for_itself(self):
        lib, slots, text = build_elf(exports=("work",), irelative=TEXT_AT)
        p = Process(self, {self.LIB: (lib, self.B1)}, vdso=self.VDSO)
        for to in (self.B1 + text["work"], self.B1 + TEXT_AT + 0x800, self.VDSO + 0x10):
            p.slot(self.B1 + slots["*"], to)
            self.clean(p)

    def test_the_address_of_a_datum_is_not_a_jump(self):
        p, slots, _ = self.pair(asked=OBJECT)
        p.slot(self.B0 + slots["work"], 0x12345678)
        self.clean(p)

    def test_the_first_library_that_has_the_name_wins(self):
        p, slots, _ = self.pair()
        other, _, text = build_elf(exports=("work",))
        q = Process(self, {self.MAIN: (open(p.files[self.MAIN], "rb").read(), self.B0),
                           self.OTHER: (other, self.B2)})
        q.slot(self.B0 + slots["work"], self.B2 + text["work"])
        self.clean(q)

    def test_another_process_with_the_same_files_somewhere_else(self):
        """Lo ya comprobado de un fichero vale para otro proceso: no se vuelven a leer sus tablas de símbolos."""
        main, slots, _ = build_elf(imports=("work",))
        lib, _, text = build_elf(exports=("work",))
        p = Process(self, {self.MAIN: (main, self.B0), self.LIB: (lib, self.B1)})
        p.slot(self.B0 + slots["work"], self.B1 + text["work"])
        with mock.patch.object(memint, "Symbols", wraps=memint.Symbols) as tables, \
                mock.patch.object(memint.statsig, "racy", lambda *_a: False):
            self.clean(p)
            first = tables.call_count
            self.clean(p)
        self.assertGreater(first, 0)
        self.assertEqual(tables.call_count, first)

    def test_what_is_between_two_segments_is_not_of_the_object(self):
        p, _, _ = self.pair()
        got = []
        with mock.patch.object(memint, "_page", lambda: PAGE):
            self.examine(p, visit=lambda q: got.extend(q.obj_at(self.B0 + at) for at in (0x1000, TEXT_AT, SIZE)))
        self.assertEqual([o and o.path for o in got], [None, self.MAIN, None])

    def test_an_entry_that_leads_to_another_name_is_said(self):
        p, slots, text = self.pair()
        p.slot(self.B0 + slots["work"], self.B1 + text["spare"])
        found, _whole = self.examine(p)
        self.assertEqual([(d["what"], d["symbol"], d["to"]) for d in found], [("slot", "work", self.LIB)])


class Tables(Case):
    """Lo que no se pudo leer entero no se juzga, y lo leído no se queda abierto ni crece sin fin."""

    def wrong(self, change=lambda lib: lib):
        main, slots, _ = build_elf(imports=("work",))
        lib, _, text = build_elf(exports=("work", "spare"))
        p = Process(self, {self.MAIN: (main, self.B0), self.LIB: (change(lib), self.B1)})
        p.slot(self.B0 + slots["work"], self.B1 + text["spare"])
        return p

    @staticmethod
    def with_names_of(size):
        def change(lib):
            at = lib.index(struct.pack("<q", memint.DT["STRSZ"]), 0xE00) + 8
            return lib[:at] + struct.pack("<Q", size) + lib[at + 8:]
        return change

    def test_a_table_too_big_or_cut_short_is_not_judged(self):
        self.assertEqual(len(self.examine(self.wrong())[0]), 1)
        for size in (memint.TABLE_MAX + 1, SIZE * 2):
            with self.subTest(size=size):
                memint.reset()
                self.clean(self.wrong(self.with_names_of(size)))

    def test_only_a_file_that_is_gone_means_looking_again(self):
        import errno
        for code, whole in ((errno.ENOENT, False), (errno.EACCES, True)):
            with self.subTest(code=code), mock.patch.object(memint.Proc, "is_still", mock.Mock(side_effect=OSError(code, ""))), \
                    mock.patch.object(memint, "_elfs", memint.OrderedDict()):
                self.assertEqual(self.examine(self.wrong()), ([], whole))

    def test_a_process_with_nothing_readable_is_counted(self):
        def look(refuse=()):
            real = memint.fusefence.proc_stat
            p = self.wrong()

            def stat(path):
                if any(path.endswith(f"/{m.rng}") for m in memint.mappings(1) if m.path in refuse):
                    raise PermissionError(13, "no")
                return real(path)
            with mock.patch.object(memint, "PROC", p.root), mock.patch.object(memint, "_page", lambda: PAGE), \
                    mock.patch.object(memint, "_exe", lambda pid: self.MAIN), \
                    mock.patch.object(memint.platform, "machine", lambda: "none"), \
                    mock.patch.object(memint.fusefence, "proc_stat", stat), \
                    mock.patch.object(memint.vitals, "_count_silenced") as count:
                memint.check(1, self.MAIN, False)
            return [c.args[0] for c in count.call_args_list]
        self.assertEqual(look((self.MAIN, self.LIB)), ["memint.unread"])
        self.assertEqual(look((self.LIB,)), [], "el resto sí se ha mirado")
        self.assertEqual(look(), [])

    def test_files_are_closed_and_reopened(self):
        lib, _, _ = build_elf(exports=("work",))
        p = Process(self, {f"/usr/lib/l{i}.so": (lib, self.B1 + i * 0x100000) for i in range(3 * memint.FILES_OPEN)})
        used = []
        self.examine(p, visit=used.append)
        q = used[0]
        self.assertLessEqual(len(q._files), 0 if q._mem is None else memint.FILES_OPEN)
        with mock.patch.object(memint, "PROC", p.root):
            q.symbols(q.objs[0])
            q.rest()
            self.assertEqual((len(q._files), q._mem, q._pagemap), (0, None, None))
            self.assertEqual(q.file(q.objs[0].key, q.objs[0].rng)(0, 4), b"\x7fELF")
            q.rest()

    def test_an_address_out_of_range_reads_as_nothing(self):
        p = self.wrong()
        got = []
        self.examine(p, visit=lambda q: got.extend((q.mem(1 << 63, 8), q.pagemap(1 << 80, 1),
                                                    q.file(q.objs[0].key, q.objs[0].rng)(1 << 63, 8))))
        self.assertEqual(got, [b"", None, b""])

    def test_the_file_is_asked_about_before_reading_its_memory(self):
        p = self.wrong()
        rng = f"{0x5000000:x}-{0x5001000:x}"
        p.lines.append((0x5000000, f"{rng} r--p 00000000 00:99 900 /mnt/x"))
        p.save()
        p.write(0x5000000, b"data")
        got = []
        with mock.patch.object(memint.fusefence, "proc_stat", side_effect=lambda path: os.stat(path)):
            os.symlink(p.files[self.MAIN], f"{p.dir}/map_files/{rng}")
            self.examine(p, visit=lambda q: got.append(q.mem(0x5000000, 4)))
        real = os.stat

        def no(path):
            if path.endswith(rng):
                raise PermissionError(13, "")
            return real(path)
        with mock.patch.object(memint.fusefence, "proc_stat", no):
            self.examine(p, visit=lambda q: got.append(q.mem(0x5000000, 4)))
        self.assertEqual(got, [b"data", b""])


class BySteps(Case):
    """El trabajo se deja y se sigue: da lo mismo que de una vez."""

    def big(self):
        names = [f"f{i}" for i in range(20)]
        main, slots, _ = build_elf(imports=names)
        lib, _, text = build_elf(exports=[*names, "spare"])
        p = Process(self, {self.MAIN: (main, self.B0), self.LIB: (lib, self.B1)})
        for name in names:
            p.slot(self.B0 + slots[name], self.B1 + text["spare"])
        return p

    def test_leaving_it_at_every_step_gives_the_same(self):
        p = self.big()
        at_once = {memint._diff_id(d) for d in self.examine(p)[0]}
        memint.reset()
        with mock.patch.object(memint, "PROC", p.root), mock.patch.object(memint, "_page", lambda: PAGE), \
                mock.patch.object(memint, "_exe", lambda pid: self.MAIN), \
                mock.patch.object(memint, "_libraries", lambda *_a: iter(())), \
                mock.patch.object(memint.platform, "machine", lambda: "none"):
            look, turns = memint.Look(1, self.MAIN, False), 0
            while look.advance(0.0) is None:
                look.proc.rest()
                look.proc.drop_tables()
                turns += 1
            look.close()
        self.assertGreater(turns, 10)
        self.assertEqual({memint._diff_id(d) for d in look.diffs}, at_once)

    def test_enough_differences_are_enough(self):
        self.assertEqual(len(self.examine(self.big())[0]), memint.CHANGES_MAX)

    def test_tables_that_do_not_fit_together_are_read_once_each(self):
        names = [f"f{i}" for i in range(20)]
        main, slots, _ = build_elf(imports=names)
        p = {self.MAIN: (main, self.B0)}
        ends = {}
        for path, base, mine in ((self.LIB, self.B1, names[::2]), (self.OTHER, self.B2, names[1::2])):
            lib, _, text = build_elf(exports=mine)
            p[path] = (lib, base)
            ends |= {n: base + text[n] for n in mine}
        p = Process(self, p)
        for name in names:
            p.slot(self.B0 + slots[name], ends[name])
        loads, load = [], memint.Symbols.load

        def counted(table):
            loads.append(1)
            return load(table)
        with mock.patch.object(memint, "SYMBOL_BYTES", 1), mock.patch.object(memint.Symbols, "load", counted):
            self.clean(p)
        self.assertLessEqual(len(loads), 3)

    def test_what_is_read_of_libraries_in_a_sweep(self):
        memint._state["hashed"] = memint.HASH_PER_SWEEP - 10
        self.assertEqual(list(memint._room(10)), [])
        waiting = memint._room(1)
        self.assertIs(next(waiting), memint.HOLD)
        memint._state["hashed"] = 0
        self.assertEqual(list(waiting), [])

    def test_a_library_is_summed_once(self):
        lib, _, _ = build_elf(exports=("work",))
        p = Process(self, {self.LIB: (lib, self.B1)})
        o = mock.Mock(st=os.stat(p.files[self.LIB]))
        asked = []

        def read(at, n):
            asked.append(at)
            return lib[at:at + n]
        proc = mock.Mock(file=lambda *_a: read)
        with mock.patch.object(memint.statsig, "racy", lambda *_a: False):
            got = [memint.finish(memint._summary(proc, o)) for _ in range(3)]
        self.assertEqual(set(got), {memint.hashlib.sha256(lib).hexdigest()})
        self.assertEqual((len(asked), memint._state["hashed"]), (1, len(lib)))


class TheCode(Case):
    def one(self, machine=memint.X86_64, **kw):
        data, slots, _ = build_elf(machine=machine, **kw)
        return Process(self, {self.MAIN: (data, self.B0)}, vdso=self.VDSO), slots

    def test_the_pages_of_the_file_are_not_read(self):
        p, _ = self.one()
        real, asked = memint.Proc.mem, []
        with mock.patch.object(memint.Proc, "mem", lambda s, at, n: asked.append(at) or real(s, at, n)):
            self.clean(p)
        self.assertEqual([at for at in asked if self.B0 + TEXT_AT <= at < self.B0 + DATA_AT], [])

    def test_a_copied_page_with_the_same_bytes(self):
        p, _ = self.one()
        p.pages(self.B0 + TEXT_AT, 0x2000, own=True)
        self.clean(p)

    def test_registered_probes(self):
        for machine, brk in ((memint.X86_64, b"\xcc"), (memint.AARCH64, struct.pack("<I", 0xD42000A0))):
            with self.subTest(machine=machine):
                memint.reset()
                p, _ = self.one(machine)
                p.write(self.B0 + TEXT_AT + 0x40, brk)
                p.pages(self.B0 + TEXT_AT, PAGE, own=True)
                asked = []
                with mock.patch.object(smbprobe, "_site_ok", lambda key, at, path, odd: asked.append(at) or True):
                    self.clean(p)
                self.assertEqual(asked, [TEXT_AT + 0x40])

    def test_a_probe_the_kernel_turned_into_a_call(self):
        nop = b"\x0f\x1f\x44\x00\x00"
        p, _ = self.one(code=nop)
        at, tramp = self.B0 + TEXT_AT, 0x700000
        p.lines.append((tramp, f"{tramp:x}-{tramp + PAGE:x} r-xp 00000000 00:00 0 [uprobes-trampoline]"))
        p.save()
        p.write(at, b"\xe8" + struct.pack("<i", tramp - at - 5))
        p.pages(at, PAGE, own=True)
        self.clean(p)

    def test_the_direct_plt_of_glibc(self):
        main, slots, _ = build_elf(imports=("work",), extra_dyn=((0x70000000, TEXT_AT + 0x20), (0x70000001, 0x20)))
        lib, _, text = build_elf(exports=("work",))
        p = Process(self, {self.MAIN: (main, self.B0), self.LIB: (lib, self.B1)})
        to, at = self.B1 + text["work"], self.B0 + TEXT_AT + 0x20
        p.slot(self.B0 + slots["work"], to)
        for jump in (b"\xe9" + struct.pack("<i", to - at - 5), b"\xd5\x00\xa1" + struct.pack("<Q", to)):
            p.write(at, (jump + b"\xcc" * 16)[:16])
            p.pages(self.B0 + TEXT_AT, PAGE, own=True)
            self.clean(p)

    def test_a_page_that_differs_is_said(self):
        p, _ = self.one()
        p.write(self.B0 + TEXT_AT + 0x40, b"\x91")
        p.pages(self.B0 + TEXT_AT, PAGE, own=True)
        found, _whole = self.examine(p)
        self.assertEqual([(d["what"], d["at"]) for d in found], [("code", TEXT_AT + 0x40)])

    def test_a_file_only_mapped_for_reading_is_not_code(self):
        p, _ = self.one()
        rng = f"{0x5000000:x}-{0x5001000:x}"
        p.lines.append((0x5000000, f"{rng} r--p 00000000 08:01 900 /var/cache/x.so"))
        os.symlink(p.files[self.MAIN], f"{p.dir}/map_files/{rng}")
        p.save()
        got = []
        self.examine(p, visit=lambda q: got.extend(o.path for o in q.objs))
        self.assertEqual(got, [self.MAIN])

    def with_a_piece(self):
        """Una página de código de una biblioteca cargada, puesta otra vez en otra dirección, con sus datos al lado: así
        hace libffi cada tanda de funciones de retorno."""
        main, slots, _ = build_elf(imports=("work",))
        lib, own, text = build_elf(imports=("work", "other"), exports=("work", "other"))
        p = Process(self, {self.MAIN: (main, self.B0), self.LIB: (lib, self.B1)})
        p.slot(self.B0 + slots["work"], self.B1 + text["work"])
        for name in own:
            p.slot(self.B1 + own[name], self.B1 + text[name])
        at, rng = 0x5000000, f"{0x5000000:x}-{0x5000000 + PAGE:x}"
        p.lines += [(at, f"{rng} r-xp {TEXT_AT + PAGE:08x} 08:01 101 {self.LIB}"),
                    (at - 4 * PAGE, f"{at - 4 * PAGE:x}-{at:x} rw-p 00000000 00:00 0 "),
                    (at + PAGE, f"{at + PAGE:x}-{at + 3 * PAGE:x} rw-p 00000000 00:00 0 ")]
        os.symlink(p.files[self.LIB], f"{p.dir}/map_files/{rng}")
        p.save()
        p.write(at - 4 * PAGE, b"IBM-1142//" * 1638)
        p.write(at, lib[TEXT_AT + PAGE:TEXT_AT + 2 * PAGE])
        p.write(at + PAGE, b"IBM-1142//" * 819)
        for lo, n, mine in ((at - 4 * PAGE, 4 * PAGE, True), (at, PAGE, False), (at + PAGE, 2 * PAGE, True)):
            p.pages(lo, n, own=mine)
        return p, at

    def test_a_piece_of_code_somewhere_else_is_not_another_copy(self):
        p, _at = self.with_a_piece()
        got = []
        self.assertEqual(self.examine(p, visit=lambda q: got.extend((o.path, len(q.pieces)) for o in q.objs)), ([], True))
        self.assertEqual(got, [(self.MAIN, 1), (self.LIB, 1)])

    def test_a_piece_that_is_not_as_its_file_is_said(self):
        p, at = self.with_a_piece()
        p.write(at + 0x40, b"\x91")
        p.pages(at, PAGE, own=True)
        found, _whole = self.examine(p)
        self.assertEqual([(d["what"], d["object"], d["at"]) for d in found], [("code", self.LIB, TEXT_AT + PAGE + 0x40)])

    def test_an_object_with_its_data_in_memory_only_is_still_loaded(self):
        """Un solo segmento con contenido del fichero; el otro empieza a cero."""
        p, _ = self.one()
        with mock.patch.object(memint, "PROC", p.root), mock.patch.object(memint, "_page", lambda: PAGE), \
                memint.Proc(1) as q:
            o = q.objs[0]
            whole = o.elf.loads
            o.elf.loads, o.has = (whole[1], (*whole[2][:2], 0, *whole[2][3:])), {0, "x"}
            self.assertTrue(o.whole())
            o.elf.loads = whole
            self.assertFalse(o.whole())

    def test_what_is_not_an_elf(self):
        for raw in (b"", b"\x7fELF", b"\x7fELF\x01\x01" + b"\0" * 80, b"\x7fELF\x02\x01" + b"\xff" * 80):
            with self.assertRaises(ValueError):
                memint.Elf(lambda at, n, raw=raw: raw[at:at + n])


class TheLibraries(Case):
    def setUp(self):
        super().setUp()
        lib, _, _ = build_elf(exports=("work",))
        self.p = Process(self, {self.LIB: (lib, self.B1)})
        self.st = os.stat(self.p.files[self.LIB])
        self.read = lambda _at, _n: b""

    def verdict(self, *, now=None, deleted=False, owner="libone1", intact=True, started=500.0, auth=True, updated=None,
                window=False, busy=False):
        from arx.modules import exeid
        o = mock.Mock(path=self.LIB, deleted=deleted, st=self.st, rng="0-1")
        o.name = os.path.basename(self.LIB)
        proc = mock.Mock(pid=1, file=lambda *_a: self.read)

        def stat(_path):
            if now is None:
                raise FileNotFoundError
            return now
        with mock.patch.object(memint.fusefence, "proc_stat", stat), \
                mock.patch.object(provenance, "package_of", lambda _p: owner), \
                mock.patch.object(provenance, "intact", lambda *_a: intact), \
                mock.patch.object(exeid, "_updated", lambda *_a: updated), \
                mock.patch.object(exeid, "changed_since", lambda *_a: False), \
                mock.patch.object(memint.os.path, "lexists", lambda _p: now is not None), \
                mock.patch.object(pkgtx, "open_now", lambda: busy), \
                mock.patch.object(memint, "_during_packages", lambda _at: window):
            return memint.finish(memint._library(proc, o, started, auth))

    def test_the_one_its_package_installed(self):
        self.assertEqual(self.verdict(now=self.st), "ok")
        self.assertEqual(self.verdict(now=self.st, intact=None), "ok", "sin respuesta no se dice nada")

    def test_of_no_package_or_not_as_installed(self):
        self.assertEqual(self.verdict(now=self.st, owner=None), "unknown")
        self.assertEqual(self.verdict(now=self.st, intact=False), "modified")
        self.assertEqual(self.verdict(now=self.st, owner=None, auth=False), "ok", "en un oyente es lo normal")

    def test_a_large_one_is_read_in_pieces_over_several_sweeps(self):
        raw = bytes(range(256)) * (3 << 12) + b"end"
        path = os.path.join(self.p.root, "large.so")
        with open(path, "wb") as f:
            f.write(raw)
        st, good = os.stat(path), ("md5", memint.hashlib.md5(raw, usedforsecurity=False).hexdigest())
        o = mock.Mock(path=path, st=st, rng="0-1")
        proc = mock.Mock(file=lambda *_a: lambda at, n: raw[at:at + n])
        for want, said in (({good}, True), ({("md5", "0" * 32)}, False), (None, None)):
            with self.subTest(want=want), mock.patch.object(memint, "HASH_PER_SWEEP", 1 << 20), \
                    mock.patch.object(provenance, "expected_digests", lambda *_a, want=want: want), \
                    mock.patch.object(provenance, "intact", side_effect=AssertionError):
                memint._state["hashed"], held, steps = 0, 0, memint._as_packaged(proc, o, (path, "x"))
                try:
                    while True:
                        if next(steps) is memint.HOLD:
                            held, memint._state["hashed"] = held + 1, 0
                except StopIteration as done:
                    self.assertEqual((done.value, held), (said, 3 if want else 0))

    def test_after_an_update_without_restarting(self):
        from arx.modules import exeid
        other = os.stat(self.p.root)
        self.assertEqual(self.verdict(now=other, deleted=True, updated=exeid.UPDATED), "ok")
        self.assertEqual(self.verdict(now=other, deleted=True, updated=None), "wait")
        self.assertEqual(self.verdict(now=other, deleted=True, updated=exeid.OTHER, busy=True), "wait")

    def test_gone_during_a_package_operation_or_not(self):
        self.assertEqual(self.verdict(deleted=True, window=True), "unsure")
        self.assertEqual(self.verdict(deleted=True), "unknown")

    def test_the_same_version_installed_again(self):
        from arx.modules import exeid
        loaded = self.p.files[self.LIB]
        with open(loaded, "rb") as f:
            raw = f.read()
        again = os.path.join(self.p.root, "again.so.1")

        def verdict(content, **kw):
            with open(again, "wb") as f:
                f.write(content)
            with mock.patch.object(self, "LIB", again), open(loaded, "rb") as f:
                self.read = lambda at, n: os.pread(f.fileno(), n, at)
                return self.verdict(now=os.stat(again), deleted=True, updated=exeid.OTHER, **kw)
        self.assertEqual(verdict(raw), "ok", "otro fichero con lo mismo dentro")
        self.assertEqual(verdict(raw[:-1] + bytes([raw[-1] ^ 1])), "unknown")
        self.assertEqual(verdict(raw + b"\0"), "unknown")
        self.assertEqual(verdict(raw, intact=False), "modified", "lo de hoy tampoco es lo del paquete")
        self.assertEqual(verdict(raw, intact=None), "ok", "sin respuesta no se dice nada")
        self.assertEqual(verdict(raw, owner=None, window=True), "unsure")

    def test_when_the_packages_were_changing(self):
        ws = {"a": [{"t0": 100, "t1": 110}], "b": [{"t0": 5000, "t1": None}]}
        with mock.patch.object(pkgtx, "windows", lambda: ws):
            got = [memint._during_packages(t) for t in (99, 100, 110.9, 111, 5000, 5100, 5000 + pkgtx.DEFER_MAX_S)]
        self.assertEqual(got, [False, True, True, False, True, True, False])


class TheFindings(Case):
    def diff(self, what="slot", exec_memory=False, mtime=100.0):
        return {"what": what, "object": self.LIB, "at": 0x40, "symbol": "work", "to": self.OTHER, "known": True,
                "exec_memory": exec_memory, "st": mock.Mock(st_mtime=mtime, st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4,
                                                            st_ctime_ns=5)}

    def sev(self, *diffs, auth=True, patcher=False):
        with mock.patch.object(memint, "_live_patcher", lambda: patcher):
            return memint._code_finding(7, self.MAIN, auth, list(diffs), 500.0)["sev"]

    def test_severity(self):
        self.assertEqual(self.sev(self.diff()), "crit")
        self.assertEqual(self.sev(self.diff(), auth=False), "high")
        self.assertEqual(self.sev(self.diff("probe")), "med")
        self.assertEqual(self.sev(self.diff(mtime=900.0)), "med", "una biblioteca reescrita con el proceso en marcha")
        self.assertEqual(self.sev(self.diff("code", exec_memory=True), patcher=True), "low")
        self.assertEqual(self.sev(self.diff("code", exec_memory=True)), "crit")

    def test_nothing_acts_on_the_service(self):
        """Solo avisa: ni el plan actúa, ni el objetivo da un proceso que parar."""
        libs = [{"what": w, "object": self.LIB, "deleted": d, "sha256": "ab" * 32}
                for w, d in (("modified", False), ("unsure", True), ("unknown", True), ("unknown", False))]
        found = [memint._library_finding(7, self.MAIN, d) for d in libs]
        with mock.patch.object(memint, "_live_patcher", lambda: False):
            found.append(memint._code_finding(7, self.MAIN, True, [self.diff()], 500.0))
        self.assertEqual([f["sev"] for f in found], ["crit", "low", "high", "high", "crit"])
        self.assertEqual([f["kind"] for f in found], ["auth_library_unknown"] * 4 + ["process_code_changed"])
        for f in found:
            self.assertFalse({"pid", "exe"} & set(f["target"]))
            self.assertTrue(f["target"]["item"] and f["why"])

    def test_the_words_are_translated(self):
        import ast
        tree = ast.parse(open(memint.__file__, encoding="utf-8").read())
        said = [n.args[0].value for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "tr"]
        self.assertGreater(len(said), 10)
        self.assertEqual([s for s in said if s not in locale_es.ES], [])


class TheTurns(Case):
    _real_listeners, _real_same = staticmethod(memint._listeners), staticmethod(memint._same)

    def setUp(self):
        super().setUp()
        self.exes = {10: "/usr/sbin/nginx", 11: "/usr/sbin/sshd", 12: "/usr/bin/bash", 13: "/usr/bin/sudo"}
        self.size, self.seen, self.maps = {p: 1 for p in self.exes}, [], {p: 1 for p in self.exes}
        self.diffs, self.half, self.long, self.fails, self.moved = {}, set(), {}, {}, set()
        test = self

        class Look:
            def __init__(self, pid, exe, auth, unless=None):
                self.pid, self.unless, self.left = pid, unless, test.long.get(pid, 0)
                self.proc, self.started, self.libs, self.extra = mock.Mock(), 500.0, [], []

            def advance(self, _end):
                pid = self.pid
                self.loaded = test.maps[pid]
                if self.loaded == self.unless:
                    return False
                test.seen.append(pid)
                if pid in test.fails:
                    raise test.fails[pid]
                self.left -= 1
                if self.left >= 0:
                    return None
                self.diffs, self.whole, self.moved = test.diffs.get(pid, []), pid not in test.half, pid in test.moved
                return True

            def close(self):
                pass
        for obj, name, new in ((memint, "_listeners", lambda: {10}), (memint, "_exe", self.exes.get), (memint, "Look", Look),
                               (memint, "_same", lambda *_a: True), (memint, "CPU_PER_SWEEP_S", 60.0),
                               (memint, "_live_patcher", lambda: False),
                               (memint.proctable, "pids", lambda: list(self.exes)),
                               (memint.proctable, "stat_fields", lambda p: ["S"] * 19 + [str(p), str(self.size[p])]),
                               (memint.platform, "machine", lambda: "x86_64"),
                               (memint.os.path, "exists", lambda _p: True)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)

    def diff(self, symbol="work"):
        return {"what": "slot", "object": self.LIB, "at": 0x40, "symbol": symbol, "to": self.OTHER, "known": True,
                "exec_memory": False, "st": os.stat(__file__)}

    def sweep(self, now, **sets):
        self.seen.clear()
        got = memint.sweep(sets, now)
        return self.seen[:], [f["target"]["service_pid"] for f in got]

    def test_new_first_then_only_what_changed_until_the_review(self):
        self.assertEqual(self.sweep(0)[0], [11, 13, 10])
        self.assertEqual(self.sweep(5)[0], [])
        self.size[13] = 2
        self.assertEqual(self.sweep(10)[0], [], "ha crecido, sin cargar nada")
        self.size[13], self.maps[13] = 3, 2
        self.assertEqual(self.sweep(15)[0], [13], "ha cargado algo")
        self.assertEqual(self.sweep(memint.REVIEW_S + 1)[0], [11, 10])

    def test_memory_without_a_file_is_not_something_loaded(self):
        code = memint.Map(1, 2, "r-xp", 0, ("08:01", "1"), "/x")
        jit = [memint.Map(n, n + 1, "r-xp", 0, None, "") for n in (5, 6)]
        self.assertEqual(memint._loaded([code]), memint._loaded([code, *jit]))
        self.assertNotEqual(memint._loaded([code]), memint._loaded([]))

    def test_those_that_check_passwords_go_first_whatever_the_rest_do(self):
        with mock.patch.object(memint, "CPU_PER_SWEEP_S", 0.0), mock.patch.object(memint, "SLICE_MIN_S", 0.0):
            for t in range(0, 40, 10):
                self.sweep(t)
            self.size[10], self.maps[10] = 2, 2
            self.assertEqual(self.sweep(memint.REVIEW_S + 40)[0], [11])
            self.assertEqual(self.sweep(memint.REVIEW_S + 41)[0], [13])
            self.assertEqual(self.sweep(memint.REVIEW_S + 42)[0], [10])

    def test_one_that_fails_waits_its_time_even_if_it_grows(self):
        self.sweep(0)
        self.fails, self.size[11], self.maps[11] = {11: OSError(5, "x")}, 2, 2
        self.assertEqual(self.sweep(5)[0], [11])
        self.size[11] = 3
        self.assertEqual(self.sweep(10)[0], [])
        self.assertEqual(self.sweep(5 + memint.RETRY_S)[0], [11])

    def test_the_last_list_of_listeners_is_kept_if_it_cannot_be_read(self):
        from arx.modules import portwatch, recon
        with mock.patch.object(recon, "_socket_inode_owners", lambda: {"7": [(10, "/x")]}):
            for listening, pids in ((OSError(5, "x"), set()), ([("", 80, 7)], {10}), (OSError(5, "x"), {10}), ([], set())):
                kw = {"side_effect": listening} if isinstance(listening, OSError) else {"return_value": listening}
                with self.subTest(listening=listening), mock.patch.object(portwatch, "listening", **kw):
                    self.assertEqual(self._real_listeners(), pids)

    def test_it_is_the_same_process_only_with_the_same_program(self):
        with mock.patch.object(memint.proctable, "_read_stat", lambda _p: ("S",) * 19 + ("7",)):
            for exe, same in (("/usr/sbin/sshd", True), ("/usr/sbin/sshd (deleted)", True), ("/opt/x", False), (None, False)):
                with self.subTest(exe=exe), mock.patch.object(memint.proctable, "_read_exe", lambda _p, exe=exe: exe):
                    self.assertEqual(self._real_same(1, "7", "/usr/sbin/sshd"), same)

    def test_what_was_left_half_done_comes_back_sooner(self):
        self.half = {11}
        self.sweep(0)
        self.assertEqual(self.sweep(memint.RETRY_S + 1)[0], [11])

    def test_the_time_of_a_sweep_is_bounded(self):
        with mock.patch.object(memint, "CPU_PER_SWEEP_S", 0.0), mock.patch.object(memint, "SLICE_MIN_S", 0.0):
            self.assertEqual([self.sweep(t)[0] for t in (0, 5, 10, 15)], [[11], [13], [10], []])

    def test_a_long_one_goes_on_where_it_was_and_then_lets_the_rest_by(self):
        self.long = {11: memint.TURNS_MAX + 2}
        with mock.patch.object(memint, "CPU_PER_SWEEP_S", 0.0), mock.patch.object(memint, "SLICE_MIN_S", 0.0):
            got = [self.sweep(t)[0] for t in range(memint.TURNS_MAX + 5)]
        self.assertEqual(got, [[11]] * memint.TURNS_MAX + [[13], [10], [11], [11], [11]])

    def test_how_many_are_left_half_way_is_bounded(self):
        self.exes = {p: "/usr/sbin/nginx" for p in range(100, 140)}
        self.size, self.maps, self.long = dict.fromkeys(self.exes, 1), dict.fromkeys(self.exes, 1), dict.fromkeys(self.exes, 3)
        with mock.patch.object(memint, "_listeners", lambda: set(self.exes)), \
                mock.patch.object(memint, "_exe", lambda p: self.exes.get(p)):
            done = set()
            for t in range(40):
                with mock.patch.object(memint.proctable, "pids", lambda: list(self.exes)):
                    self.sweep(t)
                self.assertLessEqual(sum(r["job"] is not None for r in memint._procs.values()), memint.JOBS_MAX)
                done |= {p for p, r in memint._procs.items() if r["loaded"] is not None}
        self.assertEqual(done, set(self.exes))

    def test_a_difference_is_said_when_it_is_seen_again(self):
        from arx.modules import uprobes
        self.assertGreater(memint.CONFIRM_S, uprobes.MISS_S, "la lista de sondas se rehace antes de volver a mirar")
        self.diffs[11] = [self.diff()]
        with mock.patch.object(memint.time, "sleep", side_effect=AssertionError):
            self.assertEqual(self.sweep(0)[1], [])
            self.assertEqual(self.sweep(memint.CONFIRM_S), ([11], [11]))
        self.diffs[11] = []
        self.assertEqual(self.sweep(memint.REVIEW_S + 10)[1], [])

    def test_one_that_does_not_stay_is_not_said(self):
        for t in range(memint.CONFIRMS_MAX + 3):
            self.diffs[11] = [self.diff(f"s{t}")]
            seen, said = self.sweep(t * memint.CONFIRM_S)
            self.assertEqual(said, [])
        self.assertNotIn(11, seen, "si cambian cada vez, se vuelve en el repaso")

    def test_what_changed_while_it_was_looked_at_is_looked_at_again(self):
        self.diffs[11], self.moved = [self.diff()], {11}
        for t in range(memint.CONFIRMS_MAX):
            self.assertEqual(self.sweep(t * memint.RETRY_S)[1], [])
            self.assertFalse(memint._procs[11]["pending"])
        self.moved = set()
        self.sweep(100)
        self.assertEqual(self.sweep(110)[1], [11])

    def test_one_that_fails_does_not_take_the_others_with_it(self):
        self.diffs[11] = self.diffs[10] = [self.diff()]
        self.sweep(0)
        self.assertEqual(self.sweep(5)[1], [10, 11])
        for error, counted in ((OSError(5, "x"), 0), (ValueError("x"), 1)):
            self.fails = {11: error}
            memint._procs[10]["next"] = memint._procs[11]["next"] = 10
            with self.subTest(error=error), mock.patch.object(memint.vitals, "_count_silenced") as count:
                self.assertEqual(self.sweep(10), ([11, 10], [10, 11]), "lo ya visto se mantiene")
                self.assertEqual(count.call_count, counted)
                self.assertGreater(memint._procs[11]["next"], 10)
        self.fails = {}
        self.assertEqual(self.sweep(10 + 2 * memint.RETRY_S)[0], [11])

    def test_an_incomplete_look_keeps_what_was_known(self):
        self.diffs[11] = [self.diff()]
        self.sweep(0)
        self.sweep(5)
        self.diffs[11], self.half = [], {11}
        self.assertEqual(self.sweep(memint.REVIEW_S + 10), ([13, 11, 10], [11]))

    def test_a_finding_stays_until_the_process_is_gone_or_it_is_accepted(self):
        self.diffs[11] = [self.diff()]
        self.sweep(0)
        self.assertEqual(self.sweep(5)[1], [11])
        self.assertEqual(self.sweep(6), ([], [11]))
        item = memint._procs[11]["found"][0]["target"]["item"]
        self.assertEqual(self.sweep(7, process_code={item})[1], [])
        del self.exes[11]
        self.assertEqual(self.sweep(8)[1], [])


@unittest.skipUnless(sys.platform == "linux" and os.path.exists("/proc/self/pagemap"), "solo en Linux")
class OnLinux(Case):
    @staticmethod
    def where(found) -> str:
        """Cada diferencia con lo que hay de verdad: el valor del hueco, su tramo, los de su objeto y los de libc."""
        with memint.Proc(os.getpid()) as p:
            out = []
            for d in found:
                for o in (o for o in (*p.objs, *p.pieces) if o.path == d["object"]):
                    raw = p.mem(o.base + d["at"], 8) if d["what"] == "slot" else b""
                    v = int.from_bytes(raw, "little")
                    m = p.map_at(v) if raw else None
                    out.append(f"{d['what']} {o.name} base={o.base:x} at={d['at']:x} {d['symbol']} = {v:x} in "
                               f"{m and (f'{m.lo:x}-{m.hi:x}', m.perms, m.off, m.key, m.path)}")
            names = {d["object"] for d in found}
            out += [f"{m.lo:x}-{m.hi:x} {m.perms} {m.off:x} {m.key} {m.path}" for m in p.maps
                    if m.path in names or "/libc." in m.path or not m.key]
        return "\n" + "\n".join(out)

    def test_this_interpreter_is_as_its_files_say(self):
        objs = []
        try:
            found, _whole = memint.examine(os.getpid(), visit=lambda p: objs.extend(p.objs))
        except PermissionError:
            self.skipTest("map_files necesita permisos")
        if not objs:
            self.skipTest("map_files necesita permisos")
        self.assertEqual(found, [], self.where(found) if found else None)
        self.assertTrue(any(o.name.startswith("libc.") for o in objs), [o.path for o in objs])
        # y con código suyo puesto también en otra dirección, como hacen las funciones de retorno de libffi
        libc = next(o for o in objs if o.name.startswith("libc."))
        _va, off, fsz = libc.elf.exec_segments()[0][:3]
        page = mmap.PAGESIZE
        with open(libc.path, "rb") as f:
            again = mmap.mmap(f.fileno(), page, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC,
                              offset=(off + fsz // 2) // page * page)
        self.addCleanup(again.close)
        back = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 7)
        self.assertEqual(back(), 7)
        pieces = []
        found, _whole = memint.examine(os.getpid(), visit=lambda p: pieces.extend(o.path for o in p.pieces))
        self.assertEqual(found, [], self.where(found) if found else None)
        self.assertIn(libc.path, pieces)
        t = time.thread_time()
        memint.examine(os.getpid())
        self.assertLess(time.thread_time() - t, 0.5)


if __name__ == "__main__":
    unittest.main()

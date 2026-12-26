"""0.1.3 · memint: el código y las bibliotecas de un servicio en marcha, frente a sus ficheros y paquetes.

Sin Linux: ELF mínimos y un /proc de prueba (maps, mem, pagemap y map_files), para lo que el enlazador y el sistema hacen
con el código y las tablas de saltos. Con Linux, además, el propio intérprete de la prueba.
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
            return memint._library(proc, o, started, auth)

    def test_the_one_its_package_installed(self):
        self.assertEqual(self.verdict(now=self.st), "ok")
        self.assertEqual(self.verdict(now=self.st, intact=None), "ok", "sin respuesta no se dice nada")

    def test_of_no_package_or_not_as_installed(self):
        self.assertEqual(self.verdict(now=self.st, owner=None), "unknown")
        self.assertEqual(self.verdict(now=self.st, intact=False), "modified")
        self.assertEqual(self.verdict(now=self.st, owner=None, auth=False), "ok", "en un oyente es lo normal")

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
    def setUp(self):
        super().setUp()
        self.exes = {10: "/usr/sbin/nginx", 11: "/usr/sbin/sshd", 12: "/usr/bin/bash", 13: "/usr/bin/sudo"}
        self.size, self.seen, self.maps = {p: 1 for p in self.exes}, [], {p: 1 for p in self.exes}
        self.answer = {}
        for name, new in (("_listeners", lambda: {10}), ("_exe", self.exes.get), ("_loaded", lambda p: self.maps[p]),
                          ("check", self.check)):
            m = mock.patch.object(memint, name, new)
            m.start()
            self.addCleanup(m.stop)
        for obj, name, new in ((memint.proctable, "pids", lambda: list(self.exes)),
                               (memint.proctable, "stat_fields", lambda p: ["S"] * 19 + [str(p), str(self.size[p])]),
                               (memint.platform, "machine", lambda: "x86_64"),
                               (memint.os.path, "exists", lambda _p: True)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)

    def check(self, pid, *_a):
        self.seen.append(pid)
        return self.answer.get(pid, []), pid not in self.half

    half: frozenset = frozenset()

    def sweep(self, now, **sets):
        self.seen.clear()
        got = memint.sweep(sets, now)
        return self.seen[:], got

    def test_new_first_then_only_what_changed_until_the_review(self):
        self.assertEqual(self.sweep(0)[0], [11, 13, 10])
        self.assertEqual(self.sweep(5)[0], [])
        self.size[13] = 2
        self.assertEqual(self.sweep(10)[0], [], "ha crecido, sin cargar nada")
        self.size[13], self.maps[13] = 3, 2
        self.assertEqual(self.sweep(15)[0], [13], "ha cargado algo")
        self.assertEqual(self.sweep(memint.REVIEW_S + 1)[0], [11, 10])

    def test_what_was_left_half_done_comes_back_sooner(self):
        self.half = frozenset({11})
        self.sweep(0)
        self.assertEqual(self.sweep(memint.RETRY_S + 1)[0], [11])

    def test_the_time_of_a_sweep_is_bounded(self):
        with mock.patch.object(memint, "CPU_PER_SWEEP_S", 0.0):
            self.assertEqual([self.sweep(t)[0] for t in (0, 5, 10, 15)], [[11], [13], [10], []])

    def test_a_finding_stays_until_the_process_is_gone_or_it_is_accepted(self):
        f = {"kind": memint.CODE_KIND, "fp_key": "k", "target": {"set": memint.CODE_SET, "item": "i"}}
        self.answer[11] = [f]
        self.assertEqual(self.sweep(0)[1], [f])
        self.assertEqual(self.sweep(5), ([], [f]))
        self.assertEqual(self.sweep(6, process_code={"i"})[1], [])
        del self.exes[11]
        self.assertEqual(self.sweep(7)[1], [])


@unittest.skipUnless(sys.platform == "linux" and os.path.exists("/proc/self/pagemap"), "solo en Linux")
class OnLinux(Case):
    def test_this_interpreter_is_as_its_files_say(self):
        objs = []
        try:
            found, _whole = memint.examine(os.getpid(), visit=lambda p: objs.extend(p.objs))
        except PermissionError:
            self.skipTest("map_files necesita permisos")
        if not objs:
            self.skipTest("map_files necesita permisos")
        self.assertEqual(found, [])
        self.assertTrue(any(o.name.startswith("libc.") for o in objs), [o.path for o in objs])
        t = time.thread_time()
        memint.examine(os.getpid())
        self.assertLess(time.thread_time() - t, 0.5)


if __name__ == "__main__":
    unittest.main()

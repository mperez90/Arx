"""Cada argumento de una función del núcleo se lee con su tamaño: lo que trae el resto del registro no cuenta."""
import os
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx.modules import bpflsm as b  # noqa: E402
from arx.modules import hookargs as h  # noqa: E402

DW, W, H, B = 0x79, 0x61, 0x69, 0x71
INT, PTR, LONG, SIG_T, MODE, BOOL, ENUM, UID, PAIR, PROTO, FUNC, CONST = range(1, 13)


def btf() -> b.BTF:
    """La función f(void *p, sig_t s, umode_t m, bool q, enum e, kuid_t u, struct de 16, long l, const int c) -> int."""
    strs = bytearray(b"\0")

    def name(text: str) -> int:
        strs.extend(text.encode() + b"\0")
        return len(strs) - len(text) - 1

    def one(text, kind, vlen, size, extra=b""):
        return struct.pack("<III", name(text) if text else 0, kind << 24 | vlen, size) + extra
    args = (PTR, SIG_T, MODE, BOOL, ENUM, UID, PAIR, LONG, CONST)
    types = b"".join([
        one("int", 1, 0, 4, struct.pack("<I", 32)), one("", 2, 0, 0), one("long", 1, 0, 8, struct.pack("<I", 64)),
        one("sig_t", 8, 0, INT), one("umode_t", 1, 0, 2, struct.pack("<I", 16)), one("bool", 1, 0, 1, struct.pack("<I", 8)),
        one("e", 6, 1, 4, struct.pack("<II", 0, 0)), one("kuid_t", 4, 1, 4, struct.pack("<III", 0, INT, 0)),
        one("pair", 4, 2, 16, struct.pack("<IIIIII", 0, LONG, 0, 0, LONG, 64)),
        one("", 13, len(args), INT, b"".join(struct.pack("<II", 0, a) for a in args)),
        one("f", 12, 1, PROTO), one("", 10, 0, INT)])
    return b.BTF(struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(types), len(types), len(strs)) + types + bytes(strs))


def codes(insns: bytes) -> list[int]:
    return [insns[p] for p in range(0, len(insns), 8)]


def fit(items: list, want: dict | None = None) -> list[int]:
    return codes(h.fit(b.assemble([*items, b.mov_imm(0, 0), b.exit_()]), {8: 4, 16: 2, 24: 1} if want is None else want))


class TheSizes(unittest.TestCase):
    def test_each_argument_has_the_size_its_type_says(self):
        self.assertEqual(h.sizes(btf(), FUNC), {8: 4, 16: 2, 24: 1, 32: 4, 40: 4, 72: 4, 80: 4})

    def test_what_is_not_a_function_has_none(self):
        for tid in (0, INT, PROTO, 99):
            self.assertEqual(h.sizes(btf(), tid), {}, tid)

    def test_looking_a_function_up_learns_its_sizes(self):
        with mock.patch.dict(h._sizes, clear=True):
            self.assertEqual(btf().lookup(b.BTF.KIND_FUNC, "f"), FUNC)
            self.assertEqual(h._sizes[FUNC][8], 4)

    def test_one_nobody_looked_up_is_read_from_this_kernel(self):
        with mock.patch.dict(h._sizes, clear=True), mock.patch.object(b, "kernel_btf", btf):
            self.assertEqual(h.of(FUNC)[16], 2)

    def test_a_module_does_not_change_the_kernels_own(self):
        other = btf()
        other.type_base = 500
        with mock.patch.dict(h._sizes, clear=True):
            other.lookup(b.BTF.KIND_FUNC, "f")
            self.assertEqual(h._sizes, {})


class TheReads(unittest.TestCase):
    def test_straight_from_the_context(self):
        self.assertEqual(fit([b.ldx_dw(2, 1, 0), b.ldx_dw(3, 1, 8), b.ldx_dw(4, 1, 16), b.ldx_dw(5, 1, 24)])[:4],
                         [DW, W, H, B])

    def test_only_the_width_changes(self):
        was = b.assemble([b.ldx_dw(7, 1, 8), b.mov_imm(0, 0), b.exit_()])
        now = h.fit(was, {8: 4})
        self.assertEqual((now[0], now[1:], len(now)), (W, was[1:], len(was)))

    def test_from_a_copy_kept_across_a_call(self):
        self.assertEqual(fit([b.mov_reg(6, 1), b.call(14), b.ldx_dw(1, 6, 8)])[2], W)

    def test_from_a_copy_kept_in_the_stack(self):
        self.assertEqual(fit([b.stx_dw(10, 1, -16), b.call(14), b.ldx_dw(7, 10, -16), b.ldx_dw(2, 7, 8)])[2:4], [DW, W])

    def test_something_else_at_the_same_distance_is_left_alone(self):
        self.assertEqual(fit([b.mov_reg(6, 1), b.ldx_dw(6, 6, 0), b.ldx_dw(2, 6, 8)])[2], DW)          # lo que apuntaba p
        self.assertEqual(fit([b.stx_dw(10, 1, -16), b.st_dw(10, -16, 0), b.ldx_dw(7, 10, -16),
                              b.ldx_dw(2, 7, 8)])[3], DW)                                                # el hueco, reescrito
        self.assertEqual(fit([b.ldx_dw(2, 10, -8), b.ldx_dw(3, 1, 8)])[:2], [DW, W])                    # la propia pila
        self.assertEqual(fit([b.mov_reg(2, 1), b.add_imm(2, 8), b.ldx_dw(3, 2, 8)])[2], DW)

    def test_both_sides_of_a_branch_and_a_loop(self):
        got = fit([b.mov_reg(6, 1), ("jeq_imm", 1, 0, "other"), b.ldx_dw(2, 6, 8), ("ja", "end"),
                   "other", b.ldx_dw(2, 6, 16), "end", b.ldx_dw(3, 6, 24), ("jne_imm", 3, 0, "other")])
        self.assertEqual([got[2], got[4], got[5]], [W, H, B])

    def test_a_constant_of_two_slots_is_skipped_whole(self):
        self.assertEqual(fit([b.mov_reg(6, 1), b.ld_imm64(1, 0x7900000000), b.ldx_dw(2, 6, 8)])[3], W)

    def test_inside_a_function_of_the_program(self):
        insn = struct.Struct("<BBhi").pack
        main = insn(0x85, 1 << 4, 0, 2) + insn(0xB7, 0, 0, 0) + insn(0x95, 0, 0, 0)
        called = insn(0x79, 1 << 4 | 2, 8, 0) + insn(0xB7, 0, 0, 0) + insn(0x95, 0, 0, 0)
        self.assertEqual(codes(h.fit(main + called, {8: 4}))[3], W)

    def test_nothing_narrow_nothing_touched(self):
        was = b.assemble([b.ldx_dw(2, 1, 0), b.mov_imm(0, 0), b.exit_()])
        self.assertIs(h.fit(was, {8: 4}), was)
        self.assertIs(h.fitted(was, 0), was)


class TheLoader(unittest.TestCase):
    def given(self, attach: int) -> int:
        """El primer código que recibe el núcleo de un programa que lee su segundo argumento."""
        import ctypes
        got = []

        def load(a, _name, _ptype):
            got.append(ctypes.string_at(struct.unpack_from("<Q", a, 8)[0], 8)[0])
            return 3, ""
        with mock.patch.dict(h._sizes, {FUNC: {8: 4}}, clear=True), mock.patch.object(b, "_prog_try", load):
            b._prog_load(b.assemble([b.ldx_dw(2, 1, 8), b.mov_imm(0, 0), b.exit_()]), attach)
        return got[0]

    def test_what_is_loaded_reads_each_argument_with_its_size(self):
        self.assertEqual(self.given(FUNC), W)

    def test_a_program_of_no_function_is_loaded_as_written(self):
        self.assertEqual(self.given(0), DW)

    def test_a_struct_with_nothing_inside_takes_no_slot(self):
        btf = mock.Mock(data=struct.pack("<II", 0, 2) + struct.pack("<II", 0, 3))
        btf.types = [None, ("f", h.KIND_FUNC, 0, 4, 0, 0), ("empty", h.KIND_STRUCT, 0, 0, 0, 0), ("int", h.KIND_INT, 0, 4, 0, 0),
                     ("", h.KIND_PROTO, 2, 3, 0, 0)]
        self.assertEqual(h.sizes(btf, 1), {0: 4, 8: 4})

    def test_without_the_kernel_types_it_is_not_loaded_as_if_nothing(self):
        wide = b.assemble([b.ldx_dw(2, 1, 8), b.mov_imm(0, 0), b.exit_()])
        plain = b.assemble([b.mov_imm(0, 0), b.exit_()])
        with mock.patch.dict(h._sizes, {}, clear=True), mock.patch.object(b, "kernel_btf", side_effect=OSError(12, "x")):
            with self.assertRaises(b.BpfError) as got:
                h.fitted(wide, FUNC)
            self.assertEqual(got.exception.errno, 12)
            self.assertIs(h.fitted(plain, FUNC), plain)


class WhatIsPinnedIsRecognised(unittest.TestCase):
    """El núcleo saca el tag de las instrucciones: al comparar, cada versión va con las suyas, byte a byte."""
    WIDE = b.assemble([b.ldx_dw(2, 1, 8), b.mov_imm(0, 0), b.exit_()])
    BEFORE = b.assemble([b.ldx_dw(3, 1, 8), b.mov_imm(0, 0), b.exit_()])

    def known(self, build, old=(), sizes=None) -> list:
        import ctypes
        out = []

        def load(a, _name, _ptype):
            n, at = struct.unpack_from("<IQ", a, 4)
            out.append(ctypes.string_at(at, 8 * n))
            return 3, ""
        with mock.patch.dict(h._sizes, {FUNC: {8: 4} if sizes is None else sizes}, clear=True), \
                mock.patch.object(b, "_prog_try", load), mock.patch.object(b, "old_builds", lambda link: old):
            kinds = []
            for kind, run in b._known_programs("l_x", build, {}, FUNC, b"arx_x", {}):
                run()
                kinds.append(kind)
        return list(zip(kinds, out))

    def test_what_an_earlier_version_left_goes_as_it_was_written(self):
        got = self.known(lambda o, m: self.WIDE, (lambda o, m: self.BEFORE,))
        self.assertEqual(got, [("ok", h.fit(self.WIDE, {8: 4})), ("old", self.WIDE),
                               ("old", h.fit(self.BEFORE, {8: 4})), ("old", self.BEFORE)])
        self.assertEqual(len({code for _k, code in got}), 4)

    def test_one_form_when_there_is_nothing_to_fit(self):
        self.assertEqual(self.known(lambda o, m: self.WIDE, sizes={}), [("ok", self.WIDE)])

    def test_a_set_without_a_map_of_one_still_tries_the_others(self):
        def gone(_o, _m):
            raise KeyError("lead")
        with mock.patch.object(b, "old_builds", lambda link: (lambda o, m: self.WIDE,)), \
                mock.patch.dict(h._sizes, {FUNC: {}}, clear=True), mock.patch.object(b, "_prog_try", lambda *a: (3, "")):
            (_k, first), (kind, second) = b._known_programs("l_x", gone, {}, FUNC, b"arx_x", {})
            with self.assertRaises(KeyError):
                first()
            self.assertEqual((kind, second()), ("old", (3, "")))

    def test_every_program_of_the_set_keeps_the_form_it_was_written_in(self):
        from arx.modules import coreguard
        from test_0112_bpf_alcance import AnyFds, AnyOff
        off = AnyOff({"reasons": {name: i for i, name in enumerate(coreguard.REASONS, 1)}, "kexec_regs": None,
                      "swap_calls": coreguard.SWAP_CALLS["x86_64"],
                      "btrfs": {"btrfs_vfs_inode": 376, "btrfs_root": 0, "btrfs_anon_dev": 864}})
        narrow, seen = {8 * i: 4 for i in range(8)}, 0
        with mock.patch.dict(h._sizes, {FUNC: narrow}, clear=True):
            for _hook, link, build, _name in b.SEC_PROGRAMS:
                for bld in (build, *b.old_builds(link)):
                    wide = bld(off, AnyFds())
                    forms = list(h.forms(wide, FUNC))
                    with self.subTest(link=link, build=getattr(bld, "__name__", bld)):
                        self.assertEqual(forms, [wide] if h.fit(wide, narrow) == wide else [h.fit(wide, narrow), wide])
                    seen += len(forms) == 2
        self.assertGreater(seen, 5)

    def test_a_hook_this_kernel_lacks_has_none(self):
        self.assertEqual(list(b._known_programs("l_x", None, {}, None, b"arx_x", {})), [])


if __name__ == "__main__":
    unittest.main()

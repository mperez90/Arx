"""0.1.2 · lanzamiento (rev-lanzamiento, N2): el LSM del gate niega inode_setattr (touch, chown, chmod) sobre los
directorios y ficheros de control de los cgroups de las unidades de Arx a quien no es Arx: la identidad del proceso
principal se coteja con la hora de creación del cgroup de su unidad, y root no cambia esas horas.

Sin núcleo: el programa en el intérprete por bytes de test_0112_setlinks (más el reloj y el salto entre registros que
usa la cola común), el BTF de juguete de test_060_bpflsm y bpf(2) simulado para la carga.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_0112_setlinks import ByteVM  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402

from arx.modules import bpflsm  # noqa: E402

NOW_NS = 5_000_000_000


def run_prog(code: bytes, ctx: int, vm) -> str:
    """Como ByteVM.run, más los saltos entre registros de la cola común (_self_tail)."""
    import types
    M64 = (1 << 64) - 1

    def run(self, code, ctx):
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(5000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if op == 0x2D:
                if r[dst] > r[src]:
                    pc += off
            elif op == 0x5D:
                if r[dst] != r[src]:
                    pc += off
            elif op == 0x1D:
                if r[dst] == r[src]:
                    pc += off
            elif op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = imm & M64
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & M64
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x57:   # and con inmediato (las banderas de sb_mount, rev-cgvista2)
                r[dst] &= imm & M64
            elif op == 0x67:
                r[dst] = (r[dst] << imm) & M64
            elif op == 0x4F:
                r[dst] |= r[src]
            elif op in (0x79, 0x61):
                r[dst] = self.get(r[src] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
            elif op in (0x7A, 0x62):
                self.put(r[dst] + off, 8 if op == 0x7A else 4, imm & M64)
            elif op == 0xDB:
                self.put(r[dst] + off, 8, self.get(r[dst] + off, 8) + r[src])
            elif op == 0x18:
                r[dst] = ("map", imm)
                pc += 1
            elif op in (0x15, 0x55):
                if (r[dst] == (imm & M64)) == (op == 0x15):
                    pc += off
            elif op in (0x16, 0x56):   # jeq32/jne32: los 32 bits de abajo (cgvista4)
                if ((r[dst] & 0xFFFFFFFF) == (imm & 0xFFFFFFFF)) == (op == 0x16):
                    pc += off
            elif op == 0x05:
                pc += off
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                v = r[0] - (1 << 64) if r[0] >= 1 << 63 else r[0]
                return "allow" if v == 0 else ("deny" if v == -bpflsm.EPERM else f"exit {v}")
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")
    vm.run = types.MethodType(run, vm)
    return vm.run(code, ctx)


OFF = {"d_inode": 48, "i_sb": 40, "s_magic": 96, "i_ino": 64, "setattr_dentry": 1}
MAPS = {"protect": 3, "state": 4, "tries": 5, "files": 6}
KEYS = {"protect": 4, "state": 4, "tries": 4, "files": 8}
UNIT_DIR, SLICE_FILE, LIMIT_FILE, OTHER = 7001, 7002, 7003, 9999
GUARD, ROOT = 500, 4242


class TheSetattrProgram(unittest.TestCase):
    def kernel(self, pid, ino=UNIT_DIR, magic=bpflsm.CGROUP2_MAGIC, arg=1, unlocked_until=0, systemd_may=0):
        tables = {"protect": {struct.pack("<I", GUARD): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "files": {struct.pack("<Q", UNIT_DIR): struct.pack("<I", bpflsm.ROLE_GUARD),
                            struct.pack("<Q", SLICE_FILE): struct.pack("<I", bpflsm.ROLE_SLICE_LIMITS),
                            struct.pack("<Q", LIMIT_FILE): struct.pack("<I", bpflsm.ROLE_LIMITS)},
                  "state": {struct.pack("<I", 0): struct.pack("<QQ", unlocked_until, systemd_may)}}
        vm = ByteVM(MAPS, tables, KEYS, pid)
        vm.helper = (lambda h: (lambda n, r: NOW_NS if n == bpflsm.HELPER_KTIME else h(n, r)))(vm.helper)
        ctx, dentry, inode, sb = 0x1000, 0x2000, 0x3000, 0x4000
        vm.put(ctx + 8 * arg, 8, dentry)
        vm.put(dentry + OFF["d_inode"], 8, inode)
        vm.put(inode + OFF["i_sb"], 8, sb)
        vm.put(inode + OFF["i_ino"], 8, ino)
        vm.put(sb + OFF["s_magic"], 8, magic)
        code = bpflsm.setattr_program({**OFF, "setattr_dentry": arg}, MAPS["protect"], MAPS["state"],
                                      MAPS["tries"], MAPS["files"])
        return run_prog(code, ctx, vm), tables

    def test_root_cannot_touch_the_unit_directory(self):
        got, tables = self.kernel(ROOT)
        self.assertEqual(got, "deny")
        self.assertIn(bpflsm.try_key(ROOT, bpflsm.CG_MARK), tables.get("tries", {}))        # y queda anotado

    def test_in_both_argument_positions(self):
        """5.14: (dentry, attr); 6.3 en adelante: (idmap, dentry, attr)."""
        for arg in (0, 1):
            self.assertEqual(self.kernel(ROOT, arg=arg)[0], "deny", arg)

    def test_arx_itself_can(self):
        self.assertEqual(self.kernel(GUARD)[0], "allow")

    def test_the_window_of_an_account(self):
        self.assertEqual(self.kernel(ROOT, unlocked_until=NOW_NS + 1)[0], "allow")

    def test_systemd_only_where_it_may(self):
        self.assertEqual(self.kernel(1)[0], "deny")                              # el directorio del guardián
        self.assertEqual(self.kernel(1, ino=SLICE_FILE)[0], "allow")             # un tope de encima: systemd lo pone
        self.assertEqual(self.kernel(1, ino=LIMIT_FILE)[0], "deny")              # uno de las unidades de Arx, no…
        self.assertEqual(self.kernel(1, ino=LIMIT_FILE, systemd_may=1)[0], "allow")   # …salvo cuando puede con Arx
        self.assertEqual(self.kernel(1, systemd_may=1)[0], "allow")              # un apagado

    def test_everything_else_is_left_alone(self):
        self.assertEqual(self.kernel(ROOT, ino=OTHER)[0], "allow")
        self.assertEqual(self.kernel(ROOT, magic=0xEF53)[0], "allow")           # el mismo inodo en ext4


class WhereTheDentryIs(unittest.TestCase):
    def btf(self, params):
        b = BTFBuilder()
        u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        ptr = b.add("", 2, 0, u64)
        b.struct_("task_struct", 4096, [("tgid", u64, 2000 * 8)])
        b.struct_("file", 256, [("f_mode", u64, 20 * 8), ("f_inode", ptr, 32 * 8)])
        b.struct_("inode", 256, [("i_sb", ptr, 40 * 8), ("i_ino", u64, 64 * 8)])
        b.struct_("super_block", 256, [("s_dev", u64, 16 * 8), ("s_magic", u64, 96 * 8)])
        b.struct_("dentry", 256, [("d_inode", ptr, 48 * 8)])
        for name in bpflsm.SELF_HOOKS:
            b.add(name, 12, 0, b.add("", 13, 0, 0))
        proto = b.add("", 13, len(params), 0, b"".join(struct.pack("<II", b.s(p), ptr) for p in params))
        b.add(bpflsm.SETATTR_HOOK, 12, 0, proto)
        return bpflsm.BTF(b.blob())

    def test_from_the_names_of_its_btf(self):
        self.assertEqual(bpflsm.self_offsets(self.btf(["idmap", "dentry", "attr"]))["setattr_dentry"], 1)
        off = bpflsm.self_offsets(self.btf(["dentry", "attr"]))
        self.assertEqual((off["setattr_dentry"], off["d_inode"]), (0, 48))
        self.assertIsNone(bpflsm.self_offsets(self.btf(["attr"]))["setattr_dentry"])


class TheGateLoadsIt(unittest.TestCase):
    def guard(self, off):
        loaded = []
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "self_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 100 + len(loaded)), \
                mock.patch.object(bpflsm, "prog_load", lambda code, hook, name: (loaded.append((name, hook)) or 200,
                                                                                   "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: 300):
            g = bpflsm.SelfGuard(f.name)
        return g, loaded

    BASE = {"kill": 1, "ptrace": 2, "open": 3, "tgid": 2000, "f_mode": 20, "f_inode": 32, "i_sb": 40, "i_ino": 64,
            "s_magic": 96, "s_dev": 16}

    def test_with_the_hook_it_is_attached(self):
        g, loaded = self.guard({**self.BASE, "setattr": 9, "setattr_dentry": 1, "d_inode": 48})
        self.assertIn((b"arx_self_attr", 9), loaded)
        self.assertTrue(g.setattr_guarded)

    def test_without_it_the_rest_goes_on(self):
        g, loaded = self.guard({**self.BASE, "setattr": None, "setattr_dentry": None, "d_inode": 48})
        self.assertNotIn(b"arx_self_attr", [n for n, _h in loaded])
        self.assertFalse(g.setattr_guarded)


if __name__ == "__main__":
    unittest.main()

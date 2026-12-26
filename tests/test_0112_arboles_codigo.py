"""0.1.2 · los árboles de Arx: el código que corre Arx no se escribe en su sitio (file_open e inode_setattr).

Los ficheros de `code` (el programa y las unidades de Arx, el intérprete, sus bibliotecas y la de Python) no se abren para
escribir ni se les cambia el tamaño; a los de Arx, tampoco el modo ni el dueño. Leer, ejecutar y lo que no está en
`code`, igual que siempre. Aquí, en el núcleo de mentira; la lista de ficheros y la transacción avalada, con ficheros.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import arxprog, bpflsm, kbrake, selfprotect  # noqa: E402
from test_0112_arboles_conjunto import SEC  # noqa: E402
from test_0112_arboles_mover import _Scene  # noqa: E402
from test_0112_arboles_quitar import DEV, MAPS, OFF, _run_with_and  # noqa: E402
from test_0112_bpf_alcance import cfg_problems  # noqa: E402

COFF = {**OFF, "f_inode": 32, "f_mode": 44, "i_generation": 120, "ia_valid": 4, "setattr_dentry": 1}
READ, WRITE = 1, 2
MODE, UID, GID, SIZE = 1, 2, 4, 8
MTIME = 1 << 5


class TheCodeInPlace(_Scene, unittest.TestCase):
    NOW = 10_000 * SEC

    def with_code(self, gen=7, listed_gen=7, **kw):
        vm = self.scene(**kw)
        self.own = self.build(vm, "usr/lib/arx/arx.pyz", base=self.root)
        self.py = self.build(vm, "usr/bin/python3.13", base=self.root)
        self.other = self.build(vm, "usr/bin/less", base=self.root)
        for d in (self.own, self.py, self.other):
            vm.put(vm.get(d + OFF["d_inode"], 8) + COFF["i_generation"], 4, gen)
        vm.tables["code"] = {bpflsm.file_key(DEV, self.ino(vm, d), listed_gen): struct.pack("<I", v)
                             for d, v in ((self.own, bpflsm.CODE_OWN), (self.py, bpflsm.CODE_ANY))}
        return vm

    def open(self, vm, d, mode):
        f, ctx = self.alloc(), self.alloc()
        vm.put(f + COFF["f_inode"], 8, vm.get(d + OFF["d_inode"], 8))
        vm.put(f + COFF["f_mode"], 4, mode)
        vm.put(ctx, 8, f)
        return _run_with_and(vm, bpflsm.tree_code_program(COFF, MAPS), ctx)

    def setattr(self, vm, d, valid, at=1):
        attr, ctx = self.alloc(), self.alloc()
        vm.put(attr + COFF["ia_valid"], 4, valid)
        vm.put(ctx + 8 * at, 8, d)
        vm.put(ctx + 8 * (at + 1), 8, attr)
        return _run_with_and(vm, bpflsm.tree_setattr_program({**COFF, "setattr_dentry": at}, MAPS), ctx)

    def test_it_is_read_and_run_but_not_opened_to_write(self):
        vm = self.with_code()
        for d in (self.own, self.py):
            self.assertEqual(self.open(vm, d, READ), "allow")
            self.assertEqual(self.open(vm, d, WRITE), "deny")
            self.assertEqual(self.open(vm, d, READ | WRITE), "deny")
        self.assertTrue(vm.tables["tries"])

    def test_the_attributes_each_one_keeps(self):
        vm = self.with_code()
        for at in (0, 1):                                 # sin idmap y con él
            for d, denied in ((self.own, (MODE, UID, GID, SIZE, MODE | MTIME)), (self.py, (SIZE, SIZE | MODE))):
                for v in denied:
                    self.assertEqual(self.setattr(vm, d, v, at), "deny", (at, v))
                self.assertEqual(self.setattr(vm, d, MTIME, at), "allow")
            for v in (MODE, UID, GID, UID | GID):
                self.assertEqual(self.setattr(vm, self.py, v, at), "allow", "lo que hace un gestor de paquetes")

    def test_the_rest_is_untouched_and_short(self):
        vm = self.with_code()
        self.assertEqual(self.open(vm, self.own, READ), "allow")
        self.assertLess(vm.executed, 12, "leer sale lo primero")
        self.assertEqual(self.open(vm, self.other, WRITE), "allow")
        self.assertLess(vm.executed, 45)
        self.assertEqual(self.setattr(vm, self.other, SIZE | MODE), "allow")
        self.assertEqual(vm.tables["tries"], {})

    def test_without_a_generation_and_with_another_one(self):
        vm = self.with_code(listed_gen=0)
        self.assertEqual((self.open(vm, self.py, WRITE), self.setattr(vm, self.py, SIZE)), ("deny", "deny"))
        vm = self.with_code(gen=8, listed_gen=7)          # el inodo se reutilizó: es otro fichero
        self.assertEqual((self.open(vm, self.py, WRITE), self.setattr(vm, self.py, SIZE)), ("allow", "allow"))

    def test_who_always_passes(self):
        vm = self.with_code(pid=self.GUARD, who=[(self.GUARD, bpflsm.ROLE_GUARD)])
        self.assertEqual((self.open(vm, self.own, WRITE), self.setattr(vm, self.own, MODE)), ("allow", "allow"))
        window = {struct.pack("<I", bpflsm.LEFT_WINDOW): struct.pack("<Q", self.NOW + 5 * SEC)}
        vm = self.with_code(left=window)
        self.assertEqual((self.open(vm, self.own, WRITE), self.setattr(vm, self.own, MODE)), ("allow", "allow"))
        vm = self.with_code()
        vm.tables["tx"] = {bpflsm.who_key(self.OUTSIDER, 0, self.TICKS): struct.pack("<I", 1)}
        self.assertEqual((self.open(vm, self.own, WRITE), self.setattr(vm, self.own, MODE)), ("allow", "allow"))

    def test_with_the_gate_gone(self):
        at = struct.pack("<I", bpflsm.LEFT_AT)
        for ago, want in ((10, "deny"), (200, "allow")):
            vm = self.with_code(left={at: struct.pack("<Q", self.NOW - ago * SEC)}, gate_alive=False)
            self.assertEqual((self.open(vm, self.own, WRITE), self.setattr(vm, self.own, SIZE)), (want, want))
        vm = self.with_code(left={at: struct.pack("<Q", self.NOW - SEC),
                                  struct.pack("<I", bpflsm.LEFT_PERMIT): struct.pack("<Q", 1)}, gate_alive=False)
        self.assertEqual(self.open(vm, self.own, WRITE), "allow", "se fue con permiso")

    def test_null_pointers(self):
        vm = self.with_code()
        self.assertEqual(_run_with_and(vm, bpflsm.tree_code_program(COFF, MAPS), self.alloc()), "allow")
        self.assertEqual(_run_with_and(vm, bpflsm.tree_setattr_program(COFF, MAPS), self.alloc()), "allow")

    def test_their_hooks_and_flow(self):
        progs = {p[0]: p for p in bpflsm.SEC_PROGRAMS}
        for h, fn, prog in (("tree_open", "bpf_lsm_file_open", bpflsm.tree_code_program),
                            ("tree_setattr", "bpf_lsm_inode_setattr", bpflsm.tree_setattr_program)):
            self.assertEqual(bpflsm.SEC_HOOKS[h], fn)
            self.assertIs(progs[h][2], prog)
            self.assertIn(h, bpflsm.SEC_OPTIONAL_HOOKS)
            self.assertIn(progs[h][1], bpflsm.SEC_LINKS)
            self.assertLessEqual(len(progs[h][3]), 15)
            self.assertEqual(cfg_problems(prog(COFF, MAPS)), [])
        self.assertIn("code", bpflsm.SEC_RDONLY_PROG)


    def test_what_they_need_from_btf(self):
        class Btf:
            def __init__(self, missing=()):
                self.missing = missing

            def find(self, kind, name):
                return 7

            def member(self, s, m):
                return None if m in self.missing else 8
        for missing, names, want in (((), ["idmap", "dentry", "attr"], (7, 7, 1)), ((), ["dentry", "attr"], (7, 7, 0)),
                                     ((), None, (7, None, None)), (("f_mode",), ["dentry", "attr"], (None, 7, 0)),
                                     (("ia_valid",), ["dentry", "attr"], (7, None, 0))):
            with mock.patch.object(kbrake, "func_params", lambda btf, fn, n=names: n):
                off = bpflsm.sec_offsets(Btf(missing))
            self.assertEqual((off["tree_open"], off["tree_setattr"], off["setattr_dentry"]), want, (missing, names))


class TheListOfFiles(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = os.path.realpath(t.name)
        for rel in ("lib/os.py", "lib/test/x.py", "lib/data.txt", "lib/json/decoder.py", "bin/python", "arx/a.py"):
            p = os.path.join(self.top, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(b"x")
        os.symlink("os.py", os.path.join(self.top, "lib/link.py"))
        self.paths = ([self.at("bin/python")], [self.at("lib"), self.at("arx")])
        for p in (mock.patch.object(arxprog, "code_paths", lambda: self.paths),
                  mock.patch.object(arxprog, "_code_maps", lambda pid: [("r-xp", ("0", "0"), self.at("bin/python"))]),
                  mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, dev: 5)):
            p.start()
            self.addCleanup(p.stop)

    def at(self, rel):
        return os.path.join(self.top, rel)

    def key(self, rel):
        fd = os.open(self.at(rel), os.O_RDONLY)
        try:
            return bpflsm.file_key(5, os.fstat(fd).st_ino, bpflsm.file_generation(fd))
        finally:
            os.close(fd)

    def test_which_ones_and_what_each_keeps(self):
        got = selfprotect.tree_code({})
        self.assertEqual(got[self.key("arx/a.py")], bpflsm.CODE_OWN)
        for rel in ("lib/os.py", "lib/json/decoder.py", "bin/python"):
            self.assertEqual(got[self.key(rel)], bpflsm.CODE_ANY, rel)
        for rel in ("lib/test/x.py", "lib/data.txt"):
            self.assertNotIn(self.key(rel), got)

    def test_a_file_is_opened_once_while_it_is_the_same(self):
        cache = {}
        first = selfprotect.tree_code(cache)
        with mock.patch.object(selfprotect.os, "open", side_effect=AssertionError("no abre")):
            self.assertEqual(selfprotect.tree_code(cache), first)
        old = self.key("lib/os.py")
        with open(self.at("lib/new"), "wb") as f:
            f.write(b"y")
        os.replace(self.at("lib/new"), self.at("lib/os.py"))
        got = selfprotect.tree_code(cache)
        self.assertIn(self.key("lib/os.py"), got)
        self.assertNotIn(old, got)

    def test_what_does_not_fit_is_counted_and_arx_goes_first(self):
        with mock.patch.object(bpflsm, "TREE_MAX_CODE", 1), mock.patch.object(selfprotect.vitals, "counted") as c:
            got = selfprotect.tree_code({})
        self.assertEqual(got, {self.key("arx/a.py"): bpflsm.CODE_OWN})
        self.assertEqual(c.call_count, 1)

    def test_what_runs_here_is_in_the_list(self):
        self.paths = ([os.path.realpath(sys.executable)], [os.path.dirname(os.path.realpath(os.__file__))])
        files = dict(selfprotect.code_files())
        self.assertIn(os.path.realpath(os.__file__), files)
        self.assertIn(os.path.realpath(sys.executable), files)


class TheGateWritesThem(unittest.TestCase):
    MGR, BORN = 900, 77

    def setUp(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.unlocked_until = 0.0
        self.sec = k.sec = mock.Mock()
        self.sec.fds = {"left": 1, "tx": 2, "code": 3}
        self.sec.anchors.return_value = {}
        self.k, self.now, self.alive, self.code = k, 1000.0, {}, {b"k": 8}
        for p in (mock.patch.object(selfprotect, "tree_roots", lambda: []),
                  mock.patch.object(selfprotect, "tree_code", lambda cache: dict(self.code)),
                  mock.patch.object(selfprotect, "_stat", lambda pid: self.alive.get(pid)),
                  mock.patch.object(selfprotect.time, "monotonic", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)

    def names(self):
        out = [c[0] for c in self.sec.method_calls]
        self.sec.reset_mock()
        return out

    def test_the_code_before_the_roots_and_only_when_it_changes(self):
        self.k._tree_sync()
        names = self.names()
        self.assertLess(names.index("set_code"), names.index("set_roots"))
        self.code[b"k2"] = 8
        self.k._tree_sync()
        self.assertNotIn("set_code", self.names(), "aún no toca")
        self.now += selfprotect.CODE_EVERY_S
        self.k._tree_sync()
        self.assertIn("set_code", self.names())
        self.now += selfprotect.CODE_EVERY_S
        self.k._tree_sync()
        self.assertNotIn("set_code", self.names(), "sin cambios")

    def test_the_vouched_transaction_while_it_is_that_process(self):
        self.k._tree_sync()
        self.sec.set_tx.assert_called_once_with([])
        self.sec.reset_mock()
        self.sec.anchors.return_value = {(bpflsm.ANCHOR_PKG_TX, self.MGR, self.BORN): (1.0, b""),
                                         (bpflsm.ANCHOR_SET_MADE, 5, 6): (1.0, b"")}
        self.alive = {self.MGR: (1, self.BORN), 5: (1, 6)}
        self.k._tree_sync()
        self.k._tree_sync()
        self.sec.set_tx.assert_called_once_with([(self.MGR, self.BORN)])
        self.sec.reset_mock()
        self.alive = {self.MGR: (1, self.BORN + 1)}       # ese número ya es de otro
        self.k._tree_sync()
        self.sec.set_tx.assert_called_once_with([])

    def test_noting_the_transaction_writes_it_at_once(self):
        def put(kind, a, b, *_a, **_kw):
            self.sec.anchors.return_value = {(kind, a, b): (1.0, b"")}
        self.sec.anchor_put.side_effect = put
        self.alive = {self.MGR: (1, self.BORN)}
        with mock.patch.object(selfprotect, "package_manager", lambda: self.MGR):
            self.k._note_package_tx()
        self.sec.set_tx.assert_called_once_with([(self.MGR, self.BORN)])


if __name__ == "__main__":
    unittest.main()

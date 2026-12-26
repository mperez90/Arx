"""0.1.2 · los árboles de Arx: vaciar (path_truncate y file_truncate) y enlazar (inode_link), en el núcleo de mentira.

Lo que no tiene copia sellada (lo del gate, el registro y las llaves, directamente en el estado) no se vacía ni se
enlaza en otro sitio (por ese otro nombre se vaciaría), salvo quien pasa siempre. Lo demás no se niega, y lo ajeno ni sube por los árboles (medido aquí). Y el registro: una orden lo
alarga, pero apartarlo (rotar) es del guardián.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config  # noqa: E402
from arx.modules import bpflsm, logchain, selfprotect  # noqa: E402
from test_0112_arboles_conjunto import SEC  # noqa: E402
from test_0112_arboles_mover import _Scene  # noqa: E402
from test_0112_arboles_quitar import MAPS, OFF, _run_with_and  # noqa: E402
from test_0112_bpf_alcance import cfg_problems  # noqa: E402

TOFF = {**OFF, "p_dentry": 8, "f_path": 16}


class EmptyingInTheTrees(_Scene, unittest.TestCase):
    """La misma escena que al mover (las raíces con TREE_STATE al final, `store` como un LPM_TRIE)."""
    NOW = 10_000 * SEC

    def truncate(self, vm, dentry, file=False):
        path = self.alloc()
        vm.put(path + TOFF["p_dentry"], 8, dentry)
        ctx = self.alloc()
        if file:
            f = self.alloc()
            vm.put(f + TOFF["f_path"] + TOFF["p_dentry"], 8, dentry)
            vm.put(ctx, 8, f)
            return _run_with_and(vm, bpflsm.tree_ftrunc_program(TOFF, MAPS), ctx)
        vm.put(ctx, 8, path)
        return _run_with_and(vm, bpflsm.tree_trunc_program(TOFF, MAPS), ctx)

    def link(self, vm, dentry, where=None):
        ctx = self.alloc()
        vm.put(ctx, 8, dentry)
        vm.put(ctx + 16, 8, where or self.new(vm, "root/enlace", base=self.root))
        return _run_with_and(vm, bpflsm.tree_link_program(TOFF, MAPS), ctx)

    def both(self, vm, dentry):
        return {self.truncate(vm, dentry), self.truncate(vm, dentry, file=True), self.link(vm, dentry)}

    def test_what_has_no_sealed_copy_is_not_emptied(self):
        vm = self.scene()
        for name in ("incidents.jsonl", "gate-auth.json", "logchain-certs.jsonl", "gate.tpmkey"):
            with self.subTest(name=name):
                self.assertEqual(self.both(vm, self.build(vm, name, base=self.state)), {"deny"})
        self.assertTrue(vm.tables["tries"])

    def test_the_rest_is_not_refused_and_outside_is_short(self):
        vm = self.scene()
        f = self.build(vm, "srv/www/a/b/c/d/e/f/g/index.html", base=self.root)
        self.assertEqual(self.truncate(vm, f), "allow")
        self.assertLess(vm.executed, 120, "lo ajeno: su directorio contra las raíces, sin subir")
        for d in (self.build(vm, "baseline.json", base=self.state), self.build(vm, "config.json", base=self.etc_arx),
                  self.build(vm, "incidents.jsonl", base=self.etc_arx),
                  self.build(vm, "quarantine/incidents.jsonl", base=self.state),
                  self.build(vm, "gate_state.json", base=self.state), self.temp(vm)):
            with self.subTest(d=d):
                self.assertEqual(self.both(vm, d), {"allow"})
        self.assertEqual(vm.tables["tries"], {})

    def test_who_always_passes_and_the_gate_down(self):
        vm = self.scene(pid=self.GUARD, who=[(self.GUARD, bpflsm.ROLE_GUARD)])
        self.assertEqual(self.both(vm, self.build(vm, "incidents.jsonl", base=self.state)), {"allow"})
        gone = {struct.pack("<I", bpflsm.LEFT_AT): struct.pack("<Q", self.NOW - 10 * SEC)}
        vm = self.scene(left=gone, gate_alive=False)
        self.assertEqual(self.both(vm, self.build(vm, "incidents.jsonl", base=self.state)), {"deny"})
        old = {struct.pack("<I", bpflsm.LEFT_AT): struct.pack("<Q", self.NOW - 200 * SEC)}
        vm = self.scene(left=old, gate_alive=False)
        self.assertEqual(self.both(vm, self.build(vm, "incidents.jsonl", base=self.state)), {"allow"})

    def test_null_pointers_and_doubt_outside_do_not_deny(self):
        vm = self.scene()
        self.assertEqual(_run_with_and(vm, bpflsm.tree_trunc_program(TOFF, MAPS), self.alloc()), "allow")
        self.assertEqual(_run_with_and(vm, bpflsm.tree_ftrunc_program(TOFF, MAPS), self.alloc()), "allow")
        orphan = self._dentry(vm, "incidents.jsonl", None, 0)
        vm.put(orphan + OFF["d_parent"], 8, 0)
        self.assertEqual(self.both(vm, orphan), {"allow"})
        top = self._dentry(vm, "incidents.jsonl", None, 0)        # su padre es él mismo
        self.assertEqual(self.both(vm, top), {"allow"})
        f = self.build(vm, "incidents.jsonl", base=self.state)
        vm.put(vm.get(self.state + OFF["d_inode"], 8) + OFF["i_sb"], 8, 0)   # sin superbloque: no se sabe dónde
        self.assertEqual(self.both(vm, f), {"allow"})
        vm = self.scene()
        vm.tables["roots"] = {}
        self.assertEqual(self.both(vm, self.build(vm, "incidents.jsonl", base=self.state)), {"allow"})


class TheProgramsInTheSet(unittest.TestCase):
    def test_their_hooks_links_and_flow(self):
        progs = {p[0]: p for p in bpflsm.SEC_PROGRAMS}
        for h, fn, prog in (("tree_ptrunc", "bpf_lsm_path_truncate", bpflsm.tree_trunc_program),
                            ("tree_ftrunc", "bpf_lsm_file_truncate", bpflsm.tree_ftrunc_program),
                            ("tree_link", "bpf_lsm_inode_link", bpflsm.tree_link_program)):
            self.assertEqual(bpflsm.SEC_HOOKS[h], fn)
            self.assertIs(progs[h][2], prog)
            self.assertIn(h, bpflsm.SEC_OPTIONAL_HOOKS)
            self.assertIn(progs[h][1], bpflsm.SEC_LINKS)
            self.assertLessEqual(len(progs[h][3]), 15)
            self.assertEqual(cfg_problems(prog(TOFF, MAPS)), [])

    def test_without_f_path_in_the_btf_only_ftrunc_goes(self):
        class Btf:
            def find(self, kind, name):
                return None if name == bpflsm.SETATTR_HOOK else 7

            def member(self, s, m):
                return None if (s, m) == ("file", "f_path") else 8
        off = bpflsm.sec_offsets(Btf())
        self.assertIsNotNone(off)
        self.assertIsNone(off["tree_ftrunc"])
        self.assertIsNotNone(off["tree_ptrunc"])


class OnlyTheGuardianSetsTheLogAside(unittest.TestCase):
    def test_an_order_of_root_lengthens_the_log_but_does_not_rotate_it(self):
        st = {"month": "1999-01"}
        with mock.patch.object(config, "in_service", lambda: False), mock.patch.object(selfprotect, "SOCK", __file__), \
                mock.patch.object(logchain.os, "geteuid", lambda: 0):     # con el gate en marcha
            self.assertFalse(logchain._may_rotate())
            self.assertFalse(logchain._rotation_due(st, logchain.ROTATE_BYTES, 0.0))
            with mock.patch.object(logchain.os, "listdir", side_effect=AssertionError("no mira")):
                logchain._cleanup_rotation_leftovers(__import__("pathlib").Path("/nonexistent/incidents.jsonl"))
        with mock.patch.object(config, "in_service", lambda: True), mock.patch.object(logchain.os, "geteuid",
                                                                                        lambda: 0):
            self.assertTrue(logchain._rotation_due(st, logchain.ROTATE_BYTES, 0.0))


if __name__ == "__main__":
    unittest.main()

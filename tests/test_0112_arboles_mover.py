"""0.1.2 · los árboles de Arx: mover y reemplazar (inode_rename), en el núcleo de mentira.

En los árboles de Arx (su configuración, su estado, su programa) y en sus unidades de systemd, solo se reemplaza con un
temporal de su .arx-tmp, y nunca lo que no tiene copia sellada (lo del gate y el registro, directamente en el estado).
Sacar algo, meter algo de fuera, moverlo dentro, entrar en un .arx-tmp o intercambiarlo: solo quien pasa siempre. Fuera
de los árboles, nada se niega, y el camino de lo ajeno es corto (medido aquí).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm, selfprotect, treeops  # noqa: E402
from test_0112_arboles_conjunto import SEC, TreeVM, _Task  # noqa: E402
from test_0112_arboles_quitar import DEV, MAPS, OFF, _run_with_and, _Tree  # noqa: E402
from test_0112_bpf_alcance import cfg_problems  # noqa: E402


class LpmVM(TreeVM):
    """TreeVM con `store` como un LPM_TRIE: casa la entrada de prefijo más largo cuyos bits son los de la clave."""

    def helper(self, n, r):
        if n == bpflsm.HELPER_MAP_LOOKUP and self._name(r) == "store":
            ks = bpflsm.SEC_MAP_SPECS["store"][0]
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(ks))
            bits, data = struct.unpack_from("<I", key)[0], key[4:]
            best = None
            for k, v in self.tables.get("store", {}).items():
                kb, kd = struct.unpack_from("<I", k)[0], k[4:]
                whole, rest = divmod(kb, 8)
                if kb > bits or kd[:whole] != data[:whole]:
                    continue
                if rest and (kd[whole] ^ data[whole]) >> (8 - rest):
                    continue
                if best is None or kb > best[0]:
                    best = (kb, v)
            if best is None:
                return 0
            a, self.heap = self.heap, self.heap + 64
            for i, byte in enumerate(best[1]):
                self.mem[a + i] = byte
            return a
        return super().helper(n, r)


def _store():
    return {bpflsm.SecretGuard.store_key(n, p): struct.pack("<I", c) for (n, p), c in selfprotect.tree_store().items()}


class _Scene(_Tree):
    """Los árboles en el núcleo de mentira: las raíces con TREE_STATE al final y `store` como un LPM_TRIE."""
    VMCLASS = LpmVM
    NOW = 10_000 * SEC

    def scene(self, pid=_Task.OUTSIDER, who=(), left=None, gate_alive=True, state_root=True):
        gate_key = bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS)
        tables = {"who": {**self.who(*who)}, "gone": {}, "left": left or {}, "tx": {}, "allow": {}, "tries": {},
                  "lead": {struct.pack("<I", bpflsm.LEAD_GATE): gate_key}, "store": _store()}
        if gate_alive:
            tables["who"][gate_key] = struct.pack("<I", 1)
        vm = self.kernel(pid, tables, now=self.NOW)
        root = self.build(vm, "/")
        self.etc_arx = self.build(vm, "etc/arx", base=root)
        self.state = self.build(vm, "var/lib/arx", base=root)
        self.tmp = self.build(vm, ".arx-tmp", base=self.state)
        self.etc_tmp = self.build(vm, ".arx-tmp", base=self.etc_arx)
        self.units = self.build(vm, "etc/systemd/system", base=root)
        entries = [(self.etc_arx, DEV, bpflsm.TREE_ROOT), (self.state, DEV, bpflsm.TREE_ROOT),
                   (self.units, DEV, bpflsm.TREE_UNITS), (self.tmp, DEV, bpflsm.TREE_TMP),
                   (self.etc_tmp, DEV, bpflsm.TREE_TMP)]
        if state_root:
            entries.append((self.state, DEV, bpflsm.TREE_STATE))
        vm.tables["roots"] = self.roots(vm, entries)
        self.root = root
        return vm

    def new(self, vm, path, base):
        """Un nombre que aún no existe (el dentry negativo de destino)."""
        d = self.build(vm, path, base=base)
        vm.put(d + OFF["d_inode"], 8, 0)
        return d

    def temp(self, vm, base=None):
        return self.build(vm, ".baseline.json.1.ab.tmp", base=base or self.tmp)


class MovingInTheTrees(_Scene, unittest.TestCase):
    def rename(self, vm, src, dst, flags=0):
        ctx = self.alloc()
        vm.put(ctx, 8, vm.get(self.parent(vm, src) + OFF["d_inode"], 8))
        vm.put(ctx + 8, 8, src)
        vm.put(ctx + 16, 8, vm.get(self.parent(vm, dst) + OFF["d_inode"], 8))
        vm.put(ctx + 24, 8, dst)
        vm.put(ctx + 32, 8, flags)
        return _run_with_and(vm, bpflsm.tree_rename_program(OFF, MAPS), ctx)

    def test_outside_the_trees_nothing_is_refused_and_it_is_short(self):
        vm = self.scene()
        a = self.build(vm, "home/ana/notas.txt", base=self.root)
        self.assertEqual(self.rename(vm, a, self.new(vm, "home/ana/notas.old", base=self.root)), "allow")
        self.assertLess(vm.executed, 400, "lo ajeno: dos subidas cortas, sin mapas que buscar")
        self.assertEqual(vm.tables["tries"], {})
        b = self.build(vm, "srv/www/a/b/c/d/index.html", base=self.root)
        self.assertEqual(self.rename(vm, b, self.build(vm, "srv/www/a/b/c/d/index.old", base=self.root)), "allow")
        self.assertEqual(vm.tables["tries"], {})

    def test_a_temporary_replaces_what_has_a_sealed_copy(self):
        vm = self.scene()
        self.assertEqual(self.rename(vm, self.temp(vm), self.build(vm, "baseline.json", base=self.state)), "allow")
        self.assertEqual(self.rename(vm, self.temp(vm), self.new(vm, "nuevo.json", base=self.state)), "allow")
        self.assertEqual(self.rename(vm, self.temp(vm, self.etc_tmp), self.build(vm, "secrets.json", base=self.etc_arx)),
                         "allow", "lo de /etc/arx tiene copia sellada aunque se llame como lo del estado")
        self.assertEqual(self.rename(vm, self.temp(vm), self.build(vm, "quarantine/gate_state.json", base=self.state)),
                         "allow", "solo lo que está directamente en el estado")
        self.assertEqual(vm.tables["tries"], {})

    def test_never_what_has_no_sealed_copy(self):
        vm = self.scene()
        for name in ("gate-auth.json", "gate-totp.json", "incidents.jsonl", "incidents-000001-20261224.jsonl",
                     "logchain-certs.jsonl", "node.key", ".gate-x", "gate.tpmkey", "ring.tpmkey"):
            with self.subTest(name=name):
                self.assertEqual(self.rename(vm, self.temp(vm), self.new(vm, name, base=self.state)), "deny")
                self.assertTrue(name.startswith(treeops.STORE_PREFIXES) or name.endswith(treeops.STORE_SUFFIXES))
        for name in ("gate.tpmkey.new", "gate_state.json", "witness_state.json", "logchain.json"):
            with self.subTest(name=name):   # lo que escriben también las órdenes: lo juzgan sus sellos
                self.assertEqual(self.rename(vm, self.temp(vm), self.new(vm, name, base=self.state)), "allow")
        self.assertTrue(vm.tables["tries"])

    def test_without_the_state_root_nothing_is_of_the_store(self):
        vm = self.scene(state_root=False)
        self.assertEqual(self.rename(vm, self.temp(vm), self.new(vm, "gate_state.json", base=self.state)), "allow")

    def test_a_name_that_cannot_be_read_protects(self):
        vm = self.scene()
        dst = self.new(vm, "gate_state.json", base=self.state)
        vm.put(dst + OFF["d_name"] + OFF["qstr_name"], 8, 0)
        self.assertEqual(self.rename(vm, self.temp(vm), dst), "deny")

    def test_nothing_comes_in_from_outside_or_goes_out(self):
        vm = self.scene()
        evil = self.build(vm, "tmp/evil", base=self.root)
        self.assertEqual(self.rename(vm, evil, self.build(vm, "config.json", base=self.etc_arx)), "deny")
        self.assertEqual(self.rename(vm, evil, self.new(vm, "nuevo.json", base=self.state)), "deny")
        f = self.build(vm, "baseline.json", base=self.state)
        self.assertEqual(self.rename(vm, f, self.new(vm, "tmp/baseline.json", base=self.root)), "deny")
        self.assertEqual(self.rename(vm, f, self.new(vm, "baseline.old", base=self.state)), "deny", "dentro, tampoco")
        self.assertEqual(self.rename(vm, self.state, self.new(vm, "var/lib/arx.old", base=self.root)), "deny",
                         "el propio árbol")

    def test_nothing_enters_a_tmp_but_a_temporary(self):
        vm = self.scene()
        self.assertEqual(self.rename(vm, self.build(vm, "tmp/x", base=self.root), self.new(vm, "x", base=self.tmp)),
                         "deny")
        self.assertEqual(self.rename(vm, self.build(vm, "baseline.json", base=self.state),
                                     self.new(vm, "x", base=self.tmp)), "deny")
        self.assertEqual(self.rename(vm, self.temp(vm), self.new(vm, "y", base=self.etc_tmp)), "allow")
        self.assertEqual(self.rename(vm, self.build(vm, "tmp/d", base=self.root), self.tmp), "deny",
                         "sobre el propio .arx-tmp")
        self.assertEqual(self.rename(vm, self.tmp, self.new(vm, "tmp/fuera", base=self.root)), "deny")

    def test_an_exchange_with_a_tree_is_not_a_replacement(self):
        vm = self.scene()
        self.assertEqual(self.rename(vm, self.temp(vm), self.build(vm, "baseline.json", base=self.state),
                                     flags=bpflsm.RENAME_EXCHANGE), "deny")
        a, b = self.build(vm, "home/a", base=self.root), self.build(vm, "home/b", base=self.root)
        self.assertEqual(self.rename(vm, a, b, flags=bpflsm.RENAME_EXCHANGE), "allow")

    def test_arxs_units_and_the_directory_of_units(self):
        vm = self.scene()
        evil = self.build(vm, "tmp/evil", base=self.root)
        self.assertEqual(self.rename(vm, evil, self.build(vm, "arx-gate.service", base=self.units)), "deny")
        self.assertEqual(self.rename(vm, evil, self.new(vm, "arx.service.d/zz.conf", base=self.units)), "deny")
        self.assertEqual(self.rename(vm, self.build(vm, "arx.service", base=self.units),
                                     self.new(vm, "tmp/arx.service", base=self.root)), "deny")
        self.assertEqual(self.rename(vm, evil, self.new(vm, "nginx.service", base=self.units)), "allow")
        self.assertEqual(self.rename(vm, evil, self.new(vm, "sshd.service.d/x.conf", base=self.units)), "allow")
        self.assertEqual(self.rename(vm, self.units, self.new(vm, "etc/systemd/system.old", base=self.root)), "deny",
                         "quitar de en medio el directorio entero se lleva las de Arx")
        self.assertEqual(self.rename(vm, self.build(vm, "tmp/otro", base=self.root), self.units), "deny")

    def pass_for(self, vm, name, src, op=bpflsm.ALLOW_REPLACE, until=None, pid=None):
        """La autorización de una vez: ese proceso, ese nombre del directorio de unidades y ese inodo de origen."""
        dent = self.build(vm, name, base=self.units)
        ino = vm.get(vm.get(self.parent(vm, dent) + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        key = (struct.pack("<IIQ", self.OUTSIDER if pid is None else pid, op, self.TICKS) + struct.pack("<QII", ino, DEV, 0)
               + name.encode().ljust(bpflsm.TREE_NAME_MAX, b"\0"))
        src_ino = vm.get(vm.get(src + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        vm.tables["allow"][key] = struct.pack("<QQ", self.NOW + SEC if until is None else until, src_ino)
        return dent

    def test_a_unit_with_its_authorization_once(self):
        for made in (True, False):                           # encima de la que hay, y una que aún no está
            vm = self.scene()
            src = self.build(vm, ".arx-x.service.1.ab.tmp", base=self.units)
            dst = self.pass_for(vm, "arx-x.service", src)
            if not made:
                dst = self.new(vm, "arx-x.service", base=self.units)
            self.assertEqual(self.rename(vm, src, dst), "allow")
            self.assertEqual(vm.tables["allow"], {}, "gastada")
            self.assertEqual(self.rename(vm, src, dst), "deny", "y una segunda vez, no")

    def test_an_authorization_is_only_for_what_it_says(self):
        def other_file(vm, src):
            return self.build(vm, "otra", base=self.units), {}
        cases = {"otro fichero de origen": (other_file, {}), "la de quitar": (None, {"op": bpflsm.ALLOW_REMOVE}),
                 "caducada": (None, {"until": self.NOW - 1}), "otro proceso": (None, {"pid": self.OUTSIDER + 1})}
        for why, (other, kw) in cases.items():
            with self.subTest(why):
                vm = self.scene()
                src = self.build(vm, ".arx-x.service.1.ab.tmp", base=self.units)
                dst = self.pass_for(vm, "arx-x.service", src, **kw)
                if other:
                    src, _ = other(vm, src)
                self.assertEqual(self.rename(vm, src, dst), "deny")
        vm = self.scene()
        src = self.build(vm, ".arx-x.service.1.ab.tmp", base=self.units)
        dst = self.pass_for(vm, "arx-x.service", src)
        self.assertEqual(self.rename(vm, src, dst, flags=bpflsm.RENAME_EXCHANGE), "deny", "un intercambio no es poner")

    def test_a_unit_of_another_program_whose_name_begins_the_same(self):
        vm = self.scene()
        self.assertEqual(self.rename(vm, self.build(vm, "x.tmp", base=self.units),
                                     self.build(vm, "arxiv.service", base=self.units)), "allow")

    def test_who_always_passes(self):
        for who in ((self.GUARD, bpflsm.ROLE_GUARD), (self.RELAY, bpflsm.ROLE_RELAY)):
            vm = self.scene(pid=who[0], who=[who])
            self.assertEqual(self.rename(vm, self.build(vm, "tmp/n", base=self.root),
                                         self.new(vm, "gate_state.json", base=self.state)), "allow", who)
        vm = self.scene(left={struct.pack("<I", bpflsm.LEFT_WINDOW): struct.pack("<Q", self.NOW + SEC)})
        self.assertEqual(self.rename(vm, self.build(vm, "baseline.json", base=self.state),
                                     self.new(vm, "tmp/b", base=self.root)), "allow", "la ventana")

    def test_with_the_gate_dead_without_a_permit_it_denies_and_then_opens(self):
        gone = {struct.pack("<I", bpflsm.LEFT_AT): struct.pack("<Q", self.NOW - 10 * SEC)}
        vm = self.scene(left=gone, gate_alive=False)
        self.assertEqual(self.rename(vm, self.build(vm, "tmp/e", base=self.root),
                                     self.new(vm, "x.json", base=self.state)), "deny")
        old = {struct.pack("<I", bpflsm.LEFT_AT): struct.pack("<Q", self.NOW - 200 * SEC)}
        vm = self.scene(left=old, gate_alive=False)
        self.assertEqual(self.rename(vm, self.build(vm, "tmp/e", base=self.root),
                                     self.new(vm, "x.json", base=self.state)), "allow")

    def test_null_pointers_are_not_followed(self):
        vm = self.scene()
        ctx = self.alloc()                                   # sin dentries: nada que mirar
        self.assertEqual(_run_with_and(vm, bpflsm.tree_rename_program(OFF, MAPS), ctx), "allow")
        orphan = self._dentry(vm, "huérfano", None, 0)
        vm.put(orphan + OFF["d_parent"], 8, 0)
        self.assertEqual(self.rename(vm, orphan, self.new(vm, "home/x", base=self.root)), "allow")
        vm = self.scene()
        dst = self.new(vm, "gate_state.json", base=self.state)
        ctx = self.alloc()
        vm.put(ctx + 8, 8, self.temp(vm))
        vm.put(ctx + 24, 8, dst)                             # sin el inode del directorio de destino: protege
        self.assertEqual(_run_with_and(vm, bpflsm.tree_rename_program(OFF, MAPS), ctx), "deny")

    def test_without_roots_nothing(self):
        vm = self.scene()
        vm.tables["roots"] = {}
        self.assertEqual(self.rename(vm, self.build(vm, "tmp/e", base=self.root),
                                     self.build(vm, "gate_state.json", base=self.state)), "allow")


class WhatTheGateWrites(unittest.TestCase):
    def test_the_store_is_what_treeops_calls_class_a(self):
        store = selfprotect.tree_store()
        self.assertEqual({n for n, _ in store}, set(treeops.STORE_PREFIXES))
        self.assertTrue(all(p for _, p in store))
        self.assertLessEqual(len(store), bpflsm.TREE_MAX_STORE)
        self.assertEqual(treeops.STORE_SUFFIXES, (bpflsm.TREE_STORE_SUFFIX.decode(),), "el programa mira uno")
        self.assertLessEqual(len(bpflsm.TREE_STORE_SUFFIX), 8)

    def test_the_state_root_goes_last(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            etc, state = os.path.join(d, "etc"), os.path.join(d, "state")
            for p in (etc, state, os.path.join(state, ".arx-tmp")):
                os.makedirs(p)
            with mock.patch.object(selfprotect.config, "standing_config_dir", lambda: __import__("pathlib").Path(etc)), \
                    mock.patch.object(selfprotect.config, "standing_state_dir", lambda: __import__("pathlib").Path(state)):
                roots = selfprotect.tree_roots()
            ino = os.stat(state).st_ino
        kinds = [k for _, _, k in roots]
        self.assertEqual(kinds[-1], bpflsm.TREE_STATE)
        self.assertEqual(roots[-1][0], ino, "el estado, otra vez")
        self.assertIn((ino, roots[-1][1], bpflsm.TREE_ROOT), roots)
        self.assertEqual(kinds.count(bpflsm.TREE_STATE), 1)


class TheGateWritesTheStoreBeforeTheRoots(unittest.TestCase):
    def test_once_per_set_and_before_the_roots(self):
        from unittest import mock
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.unlocked_until = 0.0
        sec = mock.Mock()
        sec.fds = {"left": 1, "store": 2}
        sec.set_roots.return_value = sec.set_store.return_value = True
        k.sec = sec
        with mock.patch.object(selfprotect, "tree_roots", lambda make=False: [(1, 2, bpflsm.TREE_ROOT)]):
            k._tree_sync()
            names = [c[0] for c in sec.method_calls]
            self.assertLess(names.index("set_store"), names.index("set_roots"))
            sec.set_store.assert_called_once_with(selfprotect.tree_store())
            sec.reset_mock()
            k._tree_sync()
            sec.set_store.assert_not_called()


class TheProgramInTheSet(unittest.TestCase):
    def test_its_hook_link_and_flow(self):
        progs = {p[0]: p for p in bpflsm.SEC_PROGRAMS}
        self.assertEqual(bpflsm.SEC_HOOKS["tree_rename"], "bpf_lsm_inode_rename")
        self.assertIs(progs["tree_rename"][2], bpflsm.tree_rename_program)
        self.assertIn("tree_rename", bpflsm.SEC_OPTIONAL_HOOKS)
        self.assertIn(progs["tree_rename"][1], bpflsm.SEC_LINKS)
        self.assertLessEqual(len(progs["tree_rename"][3]), 15)
        self.assertEqual(cfg_problems(bpflsm.tree_rename_program(OFF, MAPS)), [])


if __name__ == "__main__":
    unittest.main()

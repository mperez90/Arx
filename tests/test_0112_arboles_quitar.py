"""0.1.2 · los árboles de Arx: quitar lo que hay dentro (inode_unlink e inode_rmdir), en el núcleo de mentira.

Nada de los árboles de Arx (su configuración, su estado, su programa) ni de sus unidades de systemd se quita, salvo quien
pasa siempre (el gate, el guardián y el relevo registrados, la ventana de una cuenta, la transacción del paquete) o con
la autorización de una vez que dejó el gate para ese nombre y ese proceso. Lo de su .arx-tmp, sí. Fuera de los árboles,
nada se niega, y el camino de lo ajeno es corto (lo que cuesta, en instrucciones, medido aquí).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm  # noqa: E402
from test_0112_arboles_conjunto import MAPS as SET_MAPS, OFF as SET_OFF, SEC, TreeVM, _Task  # noqa: E402
from test_0112_bpf_alcance import cfg_problems  # noqa: E402

OFF = {**SET_OFF, "d_inode": 48, "d_parent": 24}
MAPS = {**SET_MAPS, "tries": 18}
KEYS = {n: bpflsm.SEC_MAP_SPECS[n][0] for n in MAPS}
DEV, OTHER_DEV = 0x803, 0x804


def _run_with_and(vm, code, ctx):
    """TreeVM con «and» con inmediato (0x57), suma de registros, inmediatos de 64 bits y la cuenta de instrucciones
    ejecutadas."""
    from test_0112_pinroot import _step
    r = [0] * 11
    r[1], r[10] = ctx, 0x7FFF0000
    insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
    pc, n = 0, 0
    for _ in range(50000):
        op, regs, off, imm = insns[pc]
        dst, src = regs & 0xF, regs >> 4
        n += 1
        if op == 0x57:
            r[dst] &= imm & vm.M64
            pc += 1
            continue
        if op == 0x5F:
            r[dst] &= r[src]
            pc += 1
            continue
        if op == 0x0F:
            r[dst] = (r[dst] + r[src]) & vm.M64
            pc += 1
            continue
        if op == 0x18 and src == 0:                         # un inmediato de 64 bits
            r[dst] = (imm & 0xFFFFFFFF) | ((insns[pc + 1][3] & 0xFFFFFFFF) << 32)
            pc += 2
            continue
        if op in (0x56, 0x16):
            pc += 1
            if ((r[dst] & 0xFFFFFFFF) == (imm & 0xFFFFFFFF)) == (op == 0x16):
                pc += off
            continue
        if op in (0x5D, 0x1D):
            pc += 1
            if (r[dst] == r[src]) == (op == 0x1D):
                pc += off
            continue
        if op == 0x1F:
            r[dst] = (r[dst] - r[src]) & vm.M64
            pc += 1
            continue
        if op in (0x25, 0x2D):
            pc += 1
            if r[dst] > (r[src] if op == 0x2D else imm & vm.M64):
                pc += off
            continue
        got = _step(vm, insns, pc, r)
        if isinstance(got, str):
            vm.executed = n
            return got
        pc = got
    raise AssertionError("no termina")


class _Tree(_Task):
    """Un sistema de ficheros en la memoria del núcleo de mentira: dentries con su inodo, su padre y su nombre."""
    VMCLASS = TreeVM

    def kernel(self, pid, tables, now=1000 * SEC, chain=()):
        task, leader = 0x6000, 0x7000
        vm = self.VMCLASS(MAPS, tables, KEYS, pid, task=[task], now=now)
        vm.put(task + OFF["group_leader"], 8, leader)
        vm.put(leader + OFF["tgid"], 4, pid)
        vm.put(leader + OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK + 7)
        vm.put(task + OFF["real_parent"], 8, task)
        return vm

    def setUp(self):
        self.next_addr = 0x200000
        self.inodes = {}

    def alloc(self, size=256):
        a, self.next_addr = self.next_addr, self.next_addr + size
        return a

    def build(self, vm, path, dev=DEV, base=None):
        """Los dentries de `path` desde «/» (o desde `base`, el dentry raíz de otro sistema de ficheros): el del final."""
        sb = self.alloc()
        vm.put(sb + OFF["s_dev"], 4, dev)
        if base is None:
            base = self._dentry(vm, "/", None, sb)
        cur = base
        for part in [p for p in path.split("/") if p]:
            cur = self._dentry(vm, part, cur, sb)
        return cur

    def _dentry(self, vm, name, parent, sb):
        d, ino, nm = self.alloc(), self.alloc(), self.alloc(64)
        for i, c in enumerate(name.encode() + b"\0"):
            vm.mem[nm + i] = c
        vm.put(d + OFF["d_name"] + OFF["qstr_name"], 8, nm)
        vm.put(d + OFF["d_name"] + OFF["qstr_name"] - 4, 4, len(name.encode()))   # qstr.len
        vm.put(d + OFF["d_inode"], 8, ino)
        vm.put(d + OFF["d_parent"], 8, parent if parent is not None else d)   # la raíz: su padre es ella
        vm.put(ino + OFF["i_ino"], 8, len(self.inodes) + 100)
        vm.put(ino + OFF["i_sb"], 8, sb)
        self.inodes[d] = len(self.inodes) + 100
        return d

    def ino(self, vm, d):
        return vm.get(vm.get(d + OFF["d_inode"], 8) + OFF["i_ino"], 8)

    def parent(self, vm, d):
        return vm.get(d + OFF["d_parent"], 8)

    def roots(self, vm, entries):
        val = b"".join(struct.pack("<QII", self.ino(vm, d), dev, kind) for d, dev, kind in entries)
        return {struct.pack("<I", 0): val.ljust(bpflsm.TREE_ROOT_SIZE * bpflsm.TREE_MAX_ROOTS, b"\0")}


class RemovingInTheTrees(_Tree, unittest.TestCase):
    NOW = 10_000 * SEC

    def scene(self, pid=_Task.OUTSIDER, who=(), left=None, gate_alive=True):
        gate_key = bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS)
        tables = {"who": {**self.who(*who)}, "gone": {}, "left": left or {}, "tx": {}, "allow": {}, "tries": {},
                  "lead": {struct.pack("<I", bpflsm.LEAD_GATE): gate_key}}
        if gate_alive:
            tables["who"][gate_key] = struct.pack("<I", 1)
        vm = self.kernel(pid, tables, now=self.NOW)
        root = self.build(vm, "/")
        self.etc_arx = self.build(vm, "etc/arx", base=root)
        self.state = self.build(vm, "var/lib/arx", base=root)
        self.tmp = self.build(vm, ".arx-tmp", base=self.state)
        self.units = self.build(vm, "etc/systemd/system", base=root)
        vm.tables["roots"] = self.roots(vm, [(self.etc_arx, DEV, bpflsm.TREE_ROOT), (self.state, DEV, bpflsm.TREE_ROOT),
                                             (self.units, DEV, bpflsm.TREE_UNITS), (self.tmp, DEV, bpflsm.TREE_TMP)])
        self.root = root
        return vm

    def unlink(self, vm, dentry):
        ctx = self.alloc()
        vm.put(ctx, 8, self.parent(vm, dentry))      # el inode del directorio (aquí, su dentry: basta para la clave)
        dir_inode = vm.get(self.parent(vm, dentry) + OFF["d_inode"], 8)
        vm.put(ctx, 8, dir_inode)
        vm.put(ctx + 8, 8, dentry)
        return _run_with_and(vm, bpflsm.tree_unlink_program(OFF, MAPS), ctx)

    def test_outside_the_trees_nothing_is_refused_and_it_is_short(self):
        vm = self.scene()
        f = self.build(vm, "home/ana/notas.txt", base=self.root)
        self.assertEqual(self.unlink(vm, f), "allow")
        self.assertLess(vm.executed, 300, "lo ajeno: unos pocos niveles, sin mapas que buscar")
        self.assertEqual(vm.tables["tries"], {})

    def test_what_is_in_a_tree_is_refused_to_root_and_counted(self):
        vm = self.scene()
        for d in (self.build(vm, "baseline.json", base=self.state), self.build(vm, "accounts.json", base=self.etc_arx),
                  self.build(vm, "quarantine/ab/x.bin", base=self.state)):
            with self.subTest(d=d):
                self.assertEqual(self.unlink(vm, d), "deny")
        self.assertTrue(vm.tables["tries"])

    def test_a_root_itself_and_its_tmp(self):
        vm = self.scene()
        self.assertEqual(self.unlink(vm, self.state), "deny")
        self.assertEqual(self.unlink(vm, self.tmp), "deny", "el .arx-tmp no se quita")

    def test_what_is_in_its_tmp_is_a_temporary(self):
        vm = self.scene()
        self.assertEqual(self.unlink(vm, self.build(vm, ".x.json.1.ab.tmp", base=self.tmp)), "allow")

    def test_only_arxs_units_and_their_drop_ins(self):
        vm = self.scene()
        self.assertEqual(self.unlink(vm, self.build(vm, "arx-gate.service", base=self.units)), "deny")
        self.assertEqual(self.unlink(vm, self.build(vm, "arx.service.d/50-arx-protect.conf", base=self.units)),
                         "deny")
        self.assertEqual(self.unlink(vm, self.build(vm, "sshd.service.d/x.conf", base=self.units)), "allow")
        self.assertEqual(self.unlink(vm, self.build(vm, "ar", base=self.units)), "allow")
        self.assertEqual(self.unlink(vm, self.units), "allow", "el directorio de unidades no es de Arx")

    def test_same_inode_on_another_device_is_not_a_root(self):
        vm = self.scene()
        other_root = self.build(vm, "/", dev=OTHER_DEV)
        # un inodo con el mismo número que /var/lib/arx, en otro disco: no es el árbol
        twin = self._dentry(vm, "x", other_root, vm.get(vm.get(other_root + OFF["d_inode"], 8) + OFF["i_sb"], 8))
        vm.put(vm.get(twin + OFF["d_inode"], 8) + OFF["i_ino"], 8, self.ino(vm, self.state))
        self.assertEqual(self.unlink(vm, self.build(vm, "f", dev=OTHER_DEV, base=twin)), "allow")

    def test_who_always_passes(self):
        f = None
        for who in ((self.GUARD, bpflsm.ROLE_GUARD), (self.RELAY, bpflsm.ROLE_RELAY)):
            vm = self.scene(pid=who[0], who=[who])
            f = self.build(vm, "baseline.json", base=self.state)
            self.assertEqual(self.unlink(vm, f), "allow", who)
        vm = self.scene(left={struct.pack("<I", bpflsm.LEFT_WINDOW): struct.pack("<QQ", self.NOW + SEC, 0)})
        self.assertEqual(self.unlink(vm, self.build(vm, "baseline.json", base=self.state)), "allow", "la ventana")

    def test_the_one_time_authorization_of_the_gate(self):
        vm = self.scene()
        f = self.build(vm, "pause.json", base=self.etc_arx)
        key = (struct.pack("<IIQ", self.OUTSIDER, 0, self.TICKS)
               + struct.pack("<QII", vm.get(vm.get(self.etc_arx + OFF["d_inode"], 8) + OFF["i_ino"], 8), DEV, 0)
               + b"pause.json".ljust(bpflsm.TREE_NAME_MAX, b"\0"))
        vm.tables["allow"][key] = struct.pack("<Q", self.NOW + SEC)
        self.assertEqual(self.unlink(vm, f), "allow")
        self.assertEqual(vm.tables["allow"], {}, "gastada")
        self.assertEqual(self.unlink(vm, f), "deny", "una sola vez")

    def test_with_the_gate_dead_without_a_permit_it_denies_and_then_opens(self):
        gone = {struct.pack("<I", bpflsm.LEFT_AT): struct.pack("<Q", self.NOW - 10 * SEC)}
        vm = self.scene(left=gone, gate_alive=False)
        self.assertEqual(self.unlink(vm, self.build(vm, "baseline.json", base=self.state)), "deny")
        old = {struct.pack("<I", bpflsm.LEFT_AT): struct.pack("<Q", self.NOW - 200 * SEC)}
        vm = self.scene(left=old, gate_alive=False)
        self.assertEqual(self.unlink(vm, self.build(vm, "baseline.json", base=self.state)), "allow")

    def test_a_dentry_without_inode_or_parent_is_not_followed(self):
        vm = self.scene()
        neg = self.build(vm, "neg", base=self.root)
        vm.put(neg + OFF["d_inode"], 8, 0)                 # un dentry negativo
        self.assertEqual(self.unlink(vm, neg), "allow")
        orphan = self._dentry(vm, "huérfano", None, 0)
        vm.put(orphan + OFF["d_parent"], 8, 0)
        self.assertEqual(self.unlink(vm, orphan), "allow")

    def test_without_roots_nothing(self):
        vm = self.scene()
        vm.tables["roots"] = {}
        self.assertEqual(self.unlink(vm, self.build(vm, "baseline.json", base=self.state)), "allow")


class AnAttemptIsSaidAsItself(unittest.TestCase):
    def test_its_mark_is_its_own_and_says_what_it_is(self):
        from arx.modules import selfprotect
        self.assertEqual(bpflsm.TREE_MARK, 234)
        f = selfprotect.findings([{"at": 1.0, "action": "self_denied", "sig": bpflsm.TREE_MARK, "sender": 4242,
                                   "comm": "rm", "uid": 0, "n": 1}])
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("los ficheros de Arx, sus unidades", f[0]["detail"])


class TheProgramInTheSet(unittest.TestCase):
    def test_its_hooks_links_and_flow(self):
        progs = {p[0]: p for p in bpflsm.SEC_PROGRAMS}
        for h, fn, build in (("tree_unlink", "bpf_lsm_inode_unlink", bpflsm.tree_unlink_program),
                             ("tree_rmdir", "bpf_lsm_inode_rmdir", bpflsm.tree_rmdir_program)):
            self.assertEqual(bpflsm.SEC_HOOKS[h], fn)
            self.assertIs(progs[h][2], build)
            self.assertIn(h, bpflsm.SEC_OPTIONAL_HOOKS)
            self.assertIn(progs[h][1], bpflsm.SEC_LINKS)
            self.assertLessEqual(len(progs[h][3]), 15)
        code = bpflsm.tree_unlink_program(OFF, MAPS)
        self.assertEqual(cfg_problems(code), [])


if __name__ == "__main__":
    unittest.main()

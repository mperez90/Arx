"""0.1.2 · gatepin: el backend bpf-lsm del gate, fijado en el conjunto protegido de la autoprotección, sigue negando
si el gate muere, se cuelga o lo matan, mientras el gate haya latido hace menos de GATE_GRACE_S; deja de negar solo
si el gate no vuelve, y se quita en cuanto el gate deja de decidir en el núcleo.

Sin núcleo: el programa en un intérprete (latido fresco niega, viejo o ausente deja pasar), lo que se fija y se quita,
y cómo lo hace el gate con la autoprotección. Con núcleo: lab/gatepin-lab.sh.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, gate  # noqa: E402

OFF = {"file": 64, "f_inode": 40, "i_sb": 40, "i_ino": 64, "s_magic": 96, "s_dev": 16, "hook": 1}
SHM_DEV = 25
M64 = (1 << 64) - 1


class VM:
    """El subconjunto que usa el programa, con ld_imm64, sub64, jgt y bpf_ktime_get_ns."""

    def __init__(self, maps, cgroup, now):
        self.mem: dict[int, int] = {}
        self.maps, self.cgroup, self.now, self.heap = maps, cgroup, now, 0x900000

    def alloc(self, size):
        a, self.heap = self.heap, self.heap + max(16, size)
        return a

    def run(self, prog: bytes, ctx: int) -> int:
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        pc, insns = 0, [struct.unpack_from("<BBhi", prog, i) for i in range(0, len(prog), 8)]
        for _ in range(10000):
            code, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if code == 0xBF:
                r[dst] = r[src]
            elif code == 0xB7:
                r[dst] = imm & M64
            elif code == 0x07:
                r[dst] = (r[dst] + imm) & M64
            elif code == 0x1F:
                if r[src] is None:
                    raise AssertionError(f"r{src} leído tras una llamada (el verificador: !read_ok)")
                r[dst] = (r[dst] - r[src]) & M64
            elif code in (0x79, 0x61):
                r[dst] = self.mem.get(r[src] + off, 0) & (M64 if code == 0x79 else 0xFFFFFFFF)
            elif code == 0x63:
                self.mem[r[dst] + off] = r[src] & 0xFFFFFFFF
            elif code == 0x7B:
                self.mem[r[dst] + off] = r[src]
            elif code in (0x7A, 0x62):
                self.mem[r[dst] + off] = imm & M64
            elif code == 0xDB:
                self.mem[r[dst] + off] = self.mem.get(r[dst] + off, 0) + r[src]
            elif code == 0x18:
                hi = insns[pc][3]
                r[dst] = ("map", imm) if src == 1 else ((imm & 0xFFFFFFFF) | ((hi & 0xFFFFFFFF) << 32))
                pc += 1
            elif code in (0x55, 0x15):
                if (r[dst] != (imm & M64)) == (code == 0x55):
                    pc += off
            elif code == 0x2D:
                if r[dst] > r[src]:
                    pc += off
            elif code == 0x05:
                pc += off
            elif code == 0x85:
                r[0] = self.helper(imm, r)
                for i in range(1, 6):                 # una llamada no conserva r1-r5 (como el verificador)
                    r[i] = None
            elif code == 0x95:
                v = r[0]
                return v - (1 << 64) if v >= 1 << 63 else v
            else:
                raise AssertionError(f"opcode {code:#x}")
        raise AssertionError("no exit")

    def helper(self, n, r):
        if n == bpflsm.HELPER_KTIME:
            return self.now
        if n == bpflsm.HELPER_ANCESTOR_CGROUP:
            return self.cgroup
        m = self.maps[r[1][1]]
        key = self.mem.get(r[2], 0)
        if n == bpflsm.HELPER_MAP_LOOKUP:
            return m["d"].get(key, 0)
        if n == bpflsm.HELPER_MAP_UPDATE:
            a = self.alloc(m["vs"])
            for i in range(0, m["vs"], 8):
                self.mem[a + i] = self.mem.get(r[3] + i, 0)
            m["d"][key] = a
            return 0
        raise AssertionError(n)


def kernel(now, beat):
    vm = VM({3: {"vs": 4, "d": {}}, 4: {"vs": 16, "d": {}}, 5: {"vs": 4, "d": {}}, 6: {"vs": 8, "d": {}}}, 77, now)
    vm.maps[3]["d"][77] = vm.alloc(4)
    vm.maps[5]["d"][SHM_DEV] = vm.alloc(4)
    if beat is not None:
        a = vm.alloc(8)
        vm.mem[a] = beat
        vm.maps[6]["d"][0] = a
    ctx, bprm, f, ino, sb = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000
    vm.mem.update({ctx: bprm, bprm + 64: f, f + 40: ino, ino + 64: 4242, ino + 40: sb,
                   sb + 96: bpflsm.TMPFS_MAGIC, sb + 16: SHM_DEV})
    return vm, ctx


def reachable(code: bytes) -> bool:
    n, succ, i = len(code) // 8, {}, 0
    while i < n:
        op, off = code[8 * i], struct.unpack_from("<h", code, 8 * i + 2)[0]
        if op == 0x18:
            succ[i], i = [i + 2], i + 2
            continue
        succ[i] = [] if op == 0x95 else [i + 1 + off] if op == 0x05 else \
            [i + 1, i + 1 + off] if op & 7 in (5, 6) and op != 0x85 else [i + 1]
        i += 1
    seen, todo = set(), [0]
    while todo:
        x = todo.pop()
        if x not in seen and x in succ:
            seen.add(x)
            todo += succ[x]
    return seen == set(succ) and all(t in succ for ts in succ.values() for t in ts)


class Heartbeat(unittest.TestCase):
    NOW = 10_000 * 10 ** 9

    def test_fresh_beat_denies(self):
        vm, ctx = kernel(self.NOW, self.NOW - 2 * 10 ** 9)
        self.assertEqual(vm.run(bpflsm.program(OFF, 3, 4, 5, 6), ctx), -bpflsm.EPERM)

    def test_old_beat_lets_it_through(self):
        """El gate no volvió en GATE_GRACE_S: lo fijado deja de negar solo (nada niega para siempre sin Arx)."""
        vm, ctx = kernel(self.NOW, self.NOW - bpflsm.GATE_GRACE_NS - 1)
        self.assertEqual(vm.run(bpflsm.program(OFF, 3, 4, 5, 6), ctx), 0)
        vm, ctx = kernel(self.NOW, self.NOW - bpflsm.GATE_GRACE_NS + 10 ** 9)
        self.assertEqual(vm.run(bpflsm.program(OFF, 3, 4, 5, 6), ctx), -bpflsm.EPERM)

    def test_without_heartbeat_map_as_before(self):
        vm, ctx = kernel(self.NOW, None)
        self.assertEqual(vm.run(bpflsm.program(OFF, 3, 4, 5), ctx), -bpflsm.EPERM)

    def test_grace_constant_fits_and_program_is_clean(self):
        code = bpflsm.program(OFF, 3, 4, 5, 6)
        self.assertTrue(reachable(code))
        self.assertGreater(bpflsm.GATE_GRACE_NS, 0xFFFFFFFF)      # no cabe en 32 bits: va en un ld_imm64


class Pins(unittest.TestCase):
    def enforcer(self):
        e = bpflsm.Enforcer.__new__(bpflsm.Enforcer)
        e.link_fd, e.prog_fd, e.protect_fd, e.denied_fd, e.zones_fd, e.hb_fd = 11, 12, 13, 14, 15, 16
        e.protected, e.zones, e.seen, e.pinned = {}, set(), {}, None
        return e

    def test_pin_into_pins_everything_and_names_the_map_ids(self):
        e, pinned = self.enforcer(), []
        with mock.patch.object(bpflsm, "obj_pin", lambda fd, path: pinned.append((fd, os.path.basename(path)))), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 100 + fd}):
            ids = e.pin_into("/sys/fs/bpf/arx-sec-1")
        self.assertEqual(pinned, [(11, "g_link"), (13, "g_protect"), (14, "g_denied"), (15, "g_zones"), (16, "g_hb")])
        self.assertEqual(ids, {"g_protect": 113, "g_denied": 114, "g_zones": 115, "g_hb": 116})
        self.assertEqual(e.pinned, "/sys/fs/bpf/arx-sec-1")

    def test_a_half_pin_is_undone(self):
        e, dropped = self.enforcer(), []

        def pin(fd, path):
            if fd == 14:
                raise OSError(17, "exists")
        with mock.patch.object(bpflsm, "obj_pin", pin), \
                mock.patch.object(bpflsm, "drop_gate_pins", lambda path, names=None: dropped.append(list(names))), \
                self.assertRaises(OSError):
            e.pin_into("/p")
        self.assertEqual(dropped, [["g_link", "g_protect"]])
        self.assertIsNone(e.pinned)

    def test_drop_gate_pins_takes_only_the_gates_and_ignores_missing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        for n in ("g_link", "g_hb", "who", "l_open"):
            open(os.path.join(d, n), "w").close()
        bpflsm.drop_gate_pins(d)
        self.assertEqual(sorted(os.listdir(d)), ["l_open", "who"])

    def test_beat_writes_the_monotonic_clock(self):
        e, got = self.enforcer(), []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: got.append((fd, struct.unpack("<Q", v)[0]))), \
                mock.patch.object(bpflsm.time, "monotonic_ns", return_value=1234):
            e.beat()
        self.assertEqual(got, [(16, 1234)])


class GateUsesTheSet(unittest.TestCase):
    def gate(self, sec):
        g = gate.Gate.__new__(gate.Gate)
        g.bpf = mock.Mock(pinned=None)
        g.bpf.pin_into.return_value = {"g_protect": 7}
        g.keeper = mock.Mock(sec=sec)
        g.bpf_pin_why = None
        return g

    def test_pins_into_the_protection_set_replacing_a_previous_gates(self):
        sec = mock.Mock(pinned=True, path="/sys/fs/bpf/arx-sec-9")
        g = self.gate(sec)
        with mock.patch.object(bpflsm, "drop_gate_pins") as drop:
            g._bpf_pin()
        drop.assert_called_once_with("/sys/fs/bpf/arx-sec-9")
        g.bpf.pin_into.assert_called_once_with("/sys/fs/bpf/arx-sec-9")
        sec.guard_ids.assert_called_once_with({"g_protect": 7})

    def test_without_the_set_it_lives_with_the_gate(self):
        for sec in (None, mock.Mock(pinned=False, path=None)):
            g = self.gate(sec)
            g._bpf_pin()
            g.bpf.pin_into.assert_not_called()
            self.assertIsNone(g.bpf.pinned)

    def test_not_deciding_in_the_kernel_drops_what_a_previous_gate_left(self):
        sec = mock.Mock(pinned=True, path="/p")
        g = self.gate(sec)
        g.bpf = None
        with mock.patch.object(bpflsm, "drop_gate_pins") as drop:
            g._bpf_pin()
            g._bpf_pin()
        drop.assert_called_once_with("/p")

    def test_leaving_the_kernel_unpins_before_closing(self):
        g = self.gate(None)
        bpf = g.bpf
        order = []
        bpf.unpin.side_effect = lambda: order.append("unpin")
        bpf.close.side_effect = lambda: order.append("close")
        g._bpf_drop()
        self.assertEqual(order, ["unpin", "close"])
        self.assertIsNone(g.bpf)

    def test_a_failed_pin_is_said_and_the_gate_keeps_going(self):
        sec = mock.Mock(pinned=True, path="/p")
        g = self.gate(sec)
        g.bpf.pin_into.side_effect = OSError(1, "Operation not permitted")
        with mock.patch.object(bpflsm, "drop_gate_pins"):
            g._bpf_pin()
        self.assertIn("Operation not permitted", g.bpf_pin_why)


if __name__ == "__main__":
    unittest.main()

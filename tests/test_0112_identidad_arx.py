"""0.1.2 · ¿es Arx quien corre? Por identidad (tgid y comienzo del líder), no por cgroup: el ayudante del núcleo
(bpflsm.current_ident / is_ident / sync_ident) y la identidad comprobada (selfprotect.arx_identity).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm, selfprotect  # noqa: E402

M64 = (1 << 64) - 1


class IdentVM:
    """Memoria por bytes y el subconjunto de eBPF de estos programas. `tasks`: dirección → (tgid, comienzo en ns) de
    cada task_struct (group_leader en +off["group_leader"], comienzo en +off["start"], tgid en +off["tgid"])."""

    def __init__(self, off: dict, maps: dict, keysize: dict, valsize: dict, current: int, full=()):
        self.mem: dict[int, int] = {}
        self.off, self.maps, self.keysize, self.valsize, self.current = off, maps, keysize, valsize, current
        self.tables: dict[str, dict] = {}
        self.full = set(full)
        self.calls: list[int] = []
        self.heap = 0x900000
        self.given: list = []       # (dirección, tabla, clave, tamaño) de cada valor que dio una búsqueda

    def put(self, addr, size, value):
        for i in range(size):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def get(self, addr, size):
        return sum(self.mem.get(addr + i, 0) << (8 * i) for i in range(size))

    def task(self, addr: int, tgid: int, start_ns: int, leader: int | None = None) -> int:
        self.put(addr + self.off["tgid"], 4, tgid)
        self.put(addr + self.off["group_leader"], 8, addr if leader is None else leader)
        self.put(addr + self.off["start"], 8, start_ns)
        return addr

    def run(self, code: bytes, ctx: int) -> int:
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(5000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = imm & M64
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & M64
            elif op == 0x57:
                r[dst] &= imm & M64
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x37:
                r[dst] //= imm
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
            elif op in (0x1D, 0x5D, 0x2D):          # con otro registro: ==, !=, >
                if {0x1D: r[dst] == r[src], 0x5D: r[dst] != r[src], 0x2D: r[dst] > r[src]}[op]:
                    pc += off
            elif op in (0x0F, 0x1F, 0x4F):
                r[dst] = {0x0F: r[dst] + r[src], 0x1F: r[dst] - r[src], 0x4F: r[dst] | r[src]}[op] & M64
            elif op == 0x67:
                r[dst] = (r[dst] << imm) & M64
            elif op == 0x05:
                pc += off
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                for a, table, key, n in self.given:          # un valor es memoria del mapa: lo escrito en él, queda
                    if key in table:
                        table[key] = bytes(self.mem.get(a + i, 0) for i in range(n))
                self.given.clear()
                return r[0]
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")

    def _name(self, ref):
        return {v: k for k, v in self.maps.items()}[ref[1]]

    def helper(self, n, r):
        if n == bpflsm.HELPER_PID_TGID:
            tgid = self.get(self.current + self.off["tgid"], 4)
            return (tgid << 32) | (tgid + 1)
        self.calls.append(n)
        if n in (bpflsm.HELPER_CURRENT_TASK, bpflsm.HELPER_CURRENT_TASK_BTF):
            return self.current
        if n == bpflsm.HELPER_PROBE_READ_KERNEL:
            for i in range(r[2]):
                self.mem[r[1] + i] = self.mem.get(r[3] + i, 0)
            return 0
        if n == bpflsm.HELPER_UID_GID:
            return 0
        if n == bpflsm.HELPER_KTIME:
            return 10 ** 15
        if n == bpflsm.HELPER_COMM:
            for i, ch in enumerate(b"intruso".ljust(r[2], b"\0")[:r[2]]):
                self.mem[r[1] + i] = ch
            return 0
        name = self._name(r[1])
        key = bytes(self.mem.get(r[2] + i, 0) for i in range(self.keysize[name]))
        table = self.tables.setdefault(name, {})
        if n == bpflsm.HELPER_MAP_LOOKUP:
            val = table.get(key)
            if val is None:
                return 0
            a, self.heap = self.heap, self.heap + 64
            for i, byte in enumerate(val):
                self.mem[a + i] = byte
            self.given.append((a, table, key, len(val)))
            return a
        if n == bpflsm.HELPER_MAP_UPDATE:
            if name in self.full and key not in table:
                return (-7) & M64          # E2BIG: el mapa está lleno
            table[key] = bytes(self.mem.get(r[3] + i, 0) for i in range(self.valsize[name]))
            return 0
        raise AssertionError(n)


OFF = {"tgid": 8, "group_leader": 16, "start": 24}


class CurrentIdent(unittest.TestCase):
    """El ayudante del núcleo: la clave de quien corre es su tgid y el comienzo de su LÍDER (un hilo cualquiera da la
    misma), y salta solo si está en el mapa."""

    def program(self, fd=5, task_btf=False):
        out = [*bpflsm.current_ident(OFF, -40, task_btf), *bpflsm.is_ident(fd, -40, "arx"),
               bpflsm.mov_imm(0, 0), bpflsm.exit_(), "arx", bpflsm.mov_imm(0, 1), bpflsm.exit_()]
        return bpflsm.assemble(out)

    def vm(self, tgid, start_ns, thread=False):
        vm = IdentVM(OFF, {"ident": 5}, {"ident": 16}, {"ident": 4}, current=0x1000)
        if thread:   # un hilo: su propio comienzo, y el del líder en otra task_struct
            vm.task(0x2000, tgid, start_ns)
            vm.task(0x1000, tgid, start_ns + 777 * bpflsm.NSEC_PER_TICK, leader=0x2000)
        else:
            vm.task(0x1000, tgid, start_ns)
        return vm

    def test_the_key_of_whoever_runs_is_its_tgid_and_its_leaders_start_in_ticks(self):
        vm = self.vm(4242, 123 * bpflsm.NSEC_PER_TICK + 5, thread=True)
        vm.run(bpflsm.assemble([*bpflsm.current_ident(OFF, -40), bpflsm.mov_imm(0, 0), bpflsm.exit_()]), 0)
        key = bytes(vm.mem.get(0x7FFF0000 - 40 + i, 0) for i in range(16))
        self.assertEqual(key, bpflsm.ident_key(4242, 123))

    def test_it_jumps_only_for_an_identity_in_the_map(self):
        for tgid, ticks, thread, want in ((4242, 123, False, 1), (4242, 123, True, 1),     # Arx, o un hilo suyo
                                          (4242, 124, False, 0),                            # su número, otro arranque
                                          (4243, 123, False, 0)):                           # otro proceso
            vm = self.vm(tgid, ticks * bpflsm.NSEC_PER_TICK, thread)
            for task_btf in (False, True):
                vm.tables["ident"] = {bpflsm.ident_key(4242, 123): struct.pack("<I", 1)}
                self.assertEqual(vm.run(self.program(task_btf=task_btf), 0), want, (tgid, ticks, thread, task_btf))

    def test_it_uses_only_its_16_bytes_of_stack(self):
        for task_btf in (False, True):
            vm = self.vm(4242, 123 * bpflsm.NSEC_PER_TICK)
            vm.run(bpflsm.assemble([*bpflsm.current_ident(OFF, -40, task_btf), bpflsm.mov_imm(0, 0), bpflsm.exit_()]), 0)
            used = {a - 0x7FFF0000 for a in vm.mem if 0x7FFF0000 - 512 <= a < 0x7FFF0000}
            self.assertTrue(used and min(used) >= -40 and max(used) < -24, sorted(used))

    def test_both_ways_of_reading_give_the_same_key_and_the_direct_one_asks_for_no_kernel_read(self):
        """Con el puntero BTF de la tarea actual, cargas directas: el programa no pide probe_read_kernel."""
        got = {}
        for task_btf in (False, True):
            vm = self.vm(4242, 987 * bpflsm.NSEC_PER_TICK + 9_999_999, thread=True)
            vm.run(bpflsm.assemble([*bpflsm.current_ident(OFF, -40, task_btf), bpflsm.mov_imm(0, 0), bpflsm.exit_()]), 0)
            got[task_btf] = bytes(vm.mem.get(0x7FFF0000 - 40 + i, 0) for i in range(16))
            self.assertEqual(bpflsm.HELPER_PROBE_READ_KERNEL in vm.calls, not task_btf)
            self.assertEqual(bpflsm.HELPER_CURRENT_TASK_BTF in vm.calls, task_btf)
        self.assertEqual(got[True], bpflsm.ident_key(4242, 987))
        self.assertEqual(got[True], got[False])


class SyncIdent(unittest.TestCase):
    def test_the_map_ends_with_what_is_wanted_and_says_what_it_holds(self):
        table = {bpflsm.ident_key(1, 10): b"\1\0\0\0", bpflsm.ident_key(2, 20): b"\1\0\0\0"}

        def upd(fd, k, v):
            table[k] = v

        with mock.patch.object(bpflsm, "map_update", upd), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: table.pop(k, None) is not None):
            got = bpflsm.sync_ident(5, {(2, 20), (3, 30)}, {(1, 10), (2, 20)})
        self.assertEqual(got, {(2, 20), (3, 30)})
        self.assertEqual(set(table), {bpflsm.ident_key(2, 20), bpflsm.ident_key(3, 30)})

    def test_what_cannot_be_put_is_not_held_and_never_more_than_the_map_holds(self):
        def upd(fd, k, v):
            if k == bpflsm.ident_key(9, 90):
                raise bpflsm.BpfError("lleno")

        with mock.patch.object(bpflsm, "map_update", upd), mock.patch.object(bpflsm, "map_delete", lambda fd, k: True):
            self.assertEqual(bpflsm.sync_ident(5, {(9, 90), (8, 80)}, set()), {(8, 80)})
            many = {(i, i) for i in range(bpflsm.IDENT_MAX + 5)}
            self.assertEqual(len(bpflsm.sync_ident(5, many, set())), bpflsm.IDENT_MAX)


class ArxIdentity(unittest.TestCase):
    """La identidad comprobada: el guardián y el gate (su proceso principal comprobado), nunca por cgroup ni sus hijos;
    quien pregunta, solo si es uno de los servicios de Arx."""

    def run_with(self, mains, ambiguous=(), forged=(), me=None, units=("arx.service", "arx-gate.service")):
        stats = {1001: (1, 501), 1002: (1, 502), 1003: (1, 503), 1004: (1, 504)}
        with mock.patch.object(selfprotect, "_identity_units", lambda: units), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: mains.get(unit)), \
                mock.patch.dict(selfprotect._ambiguous, {u: [1, 2] for u in ambiguous}, clear=True), \
                mock.patch.dict(selfprotect._forged, {u: 9 for u in forged}, clear=True), \
                mock.patch.object(selfprotect, "_stat", lambda pid: stats.get(pid)), \
                mock.patch.object(selfprotect.os, "getpid", lambda: me or 4444):
            return selfprotect.arx_identity()

    def test_the_guardian_and_the_gate_verified(self):
        got = self.run_with({"arx.service": 1001, "arx-gate.service": 1002})
        self.assertEqual(got, {(1001, 501), (1002, 502)})

    def test_a_unit_in_doubt_or_with_a_forged_main_gives_no_one(self):
        self.assertEqual(self.run_with({"arx.service": 1001, "arx-gate.service": 1002}, ambiguous=("arx.service",)),
                         {(1002, 502)})
        self.assertEqual(self.run_with({"arx.service": 1001, "arx-gate.service": 1002}, forged=("arx-gate.service",)),
                         {(1001, 501)})
        self.assertEqual(self.run_with({}), set())

    def test_whoever_asks_is_in_only_as_one_of_the_services(self):
        units = ("arx.service", "arx-gate.service", "arx-dnsearly.service")
        mains = {"arx.service": 1001, "arx-gate.service": 1002, "arx-dnsearly.service": 1003}
        self.assertEqual(self.run_with(mains, units=units, me=4444), {(1001, 501), (1002, 502)})  # la CLI: fuera
        self.assertEqual(self.run_with(mains, units=units, me=1003),                             # el vigía, sí
                         {(1001, 501), (1002, 502), (1003, 503)})


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · gatepin: el backend bpf-lsm del gate, fijado en el conjunto protegido de la autoprotección, sigue negando
si el gate muere, se cuelga o lo matan, mientras el gate haya latido hace menos de GATE_GRACE_S; deja de negar solo
si el gate no vuelve, y se quita en cuanto el gate deja de decidir en el núcleo.

Sin núcleo: el programa en un intérprete (latido fresco niega, viejo o ausente deja pasar), lo que se fija y se quita,
y cómo lo hace el gate con la autoprotección. Con núcleo: lab/gatepin-lab.sh.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, custodybook, gate  # noqa: E402


class AnyFds(dict):
    def __missing__(self, key):
        return 7

    def __contains__(self, key):
        return True

OFF = {"i_uid": 4, "file": 64, "f_inode": 40, "i_sb": 40, "i_ino": 64, "s_magic": 96, "s_dev": 16, "hook": 1}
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
    vm.maps[5]["d"][SHM_DEV] = a = vm.alloc(4)
    vm.mem[a] = bpflsm.ZONE_TMPFS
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
        e.link_fd, e.prog_fd, e.protect_fd, e.denied_fd, e.zones_fd, e.hb_fd, e.by_fd = 11, 12, 13, 14, 15, 16, 17
        e.protected, e.zones, e.owed, e.pinned, e.mono_offset_ns = {}, set(), {}, None, 0
        return e

    def test_policy_and_heartbeat_maps_are_read_only_for_programs(self):
        """Revisión G1: lo que el programa solo lee, con BPF_F_RDONLY_PROG (como los mapas del conjunto); lo negado no."""
        made = {}

        def map_create(ks, vs, n, name, kind=bpflsm.BPF_MAP_TYPE_HASH, flags=0):
            made[name] = flags
            return 10 + len(made)
        with tempfile.NamedTemporaryFile() as btf, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "offsets", lambda b: dict(OFF)), \
                mock.patch.object(bpflsm, "map_create", map_create), \
                mock.patch.object(bpflsm, "map_update", lambda *a: None), \
                mock.patch.object(bpflsm, "prog_load", lambda code, hook, *a, **k: (20, "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: 21):
            bpflsm.Enforcer(btf.name)
        for name in (b"arx_protect", b"arx_zones", b"arx_gate_hb"):
            self.assertTrue(made[name] & bpflsm.BPF_F_RDONLY_PROG, name)
        for name in (b"arx_denied", bpflsm.BY_MAP):
            self.assertFalse(made[name] & bpflsm.BPF_F_RDONLY_PROG, name)

    def test_only_the_link_is_pinned(self):
        """Comprobación de la revisión: lo negado no tiene ruta (el gate siguiente llega desde el enlace)."""
        e, pinned = self.enforcer(), []
        with mock.patch.object(bpflsm, "obj_pin", lambda fd, path: pinned.append((fd, os.path.basename(path)))), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 100 + fd}):
            self.assertEqual(e.gate_ids(), {"g_denied": 114, "g_denied_by": 117, "g_protect": 113, "g_zones": 115, "g_hb": 116})
            e.pin_into("/sys/fs/bpf/arx-sec-1")
        self.assertEqual(pinned, [(11, "g_link")])
        self.assertEqual(bpflsm.GATE_PINS, ("g_link",))
        self.assertEqual(e.pinned, "/sys/fs/bpf/arx-sec-1")

    def test_a_failed_pin_leaves_nothing_pinned(self):
        e = self.enforcer()
        with mock.patch.object(bpflsm, "obj_pin", side_effect=OSError(17, "exists")), self.assertRaises(OSError):
            e.pin_into("/p")
        self.assertIsNone(e.pinned)

    def test_the_live_gate_consumes_what_it_counts(self):
        """U1: cada entrada de lo negado se lee y se borra en una llamada; lo que queda es lo que nadie contó."""
        e = self.enforcer()
        store = {14: {struct.pack("<Q", 7): struct.pack("<QQ", 3, 99)},
                 17: {struct.pack("<QII", 7, 33, 0): struct.pack("<QQQ", 3, 99, 0)}}
        e.protected = {7: "web.service"}

        def take(fd, key, vs):
            return store[fd].pop(key)
        with mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: dict(store[fd])), \
                mock.patch.object(bpflsm, "map_take", take):
            self.assertEqual(e.denials(), [{"cgroup": 7, "unit": "web.service", "n": 3, "ino": 99, "uid": 33, "owner": 0}])
            self.assertEqual(e.denials(), [])                      # ya contado: no vuelve a salir
        self.assertEqual(store, {14: {}, 17: {}})

    def test_map_take_falls_back_on_old_kernels(self):
        calls = []

        def elem(cmd, fd, key, value=None, flags=0):
            calls.append(cmd)
            if cmd == bpflsm.BPF_MAP_LOOKUP_AND_DELETE_ELEM:
                raise bpflsm.BpfError(22, "Invalid argument")
            return struct.pack("<QQ", 5, 1) if cmd == bpflsm.BPF_MAP_LOOKUP_ELEM else None
        self.addCleanup(bpflsm._TAKE_OK.__setitem__, 0, True)
        with mock.patch.object(bpflsm, "_elem", elem):
            self.assertEqual(bpflsm.map_take(3, b"k" * 8, 16), struct.pack("<QQ", 5, 1))
            self.assertEqual(bpflsm.map_take(3, b"k" * 8, 16), struct.pack("<QQ", 5, 1))
        self.assertEqual(calls, [bpflsm.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpflsm.BPF_MAP_LOOKUP_ELEM,
                                 bpflsm.BPF_MAP_DELETE_ELEM, bpflsm.BPF_MAP_LOOKUP_ELEM, bpflsm.BPF_MAP_DELETE_ELEM])

    def test_the_set_refuses_any_descriptor_of_the_denials_to_the_unregistered(self):
        """Comprobación de la revisión: lo negado va en «ids» con IDS_ANY_FD; el programa del conjunto mira ese valor
        antes de mirar si es para escribir (lectura vacante aparte)."""
        g = bpflsm.SecretGuard("/p", {"ids": 5}, {}, True)
        done = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: done.append(struct.unpack("<I", v)[0])):
            g.guard_ids({"g_denied": 113, "g_denied_by": 117, "g_hb": 116})
        self.assertEqual(done, [bpflsm.IDS_ANY_FD, bpflsm.IDS_ANY_FD, 1])
        code = bpflsm.sec_map_program({"map_id": 48, "group_leader": 1, "start": 2}, AnyFds())
        imms = {struct.unpack("<i", code[i + 4:i + 8])[0] for i in range(0, len(code), 8) if code[i] == 0x15}
        self.assertIn(bpflsm.IDS_ANY_FD, imms)
        self.assertTrue(reachable(code))

    def test_drop_gate_pins_takes_only_the_gates_and_ignores_missing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        for n in ("g_link", "who", "l_open"):
            open(os.path.join(d, n), "w").close()
        bpflsm.drop_gate_pins(d)
        self.assertEqual(sorted(os.listdir(d)), ["l_open", "who"])

    def test_beat_uses_the_kernels_clock_also_in_a_time_namespace(self):
        """Revisión G5: dentro de un espacio de nombres de tiempo, CLOCK_MONOTONIC lleva su desplazamiento y
        bpf_ktime_get_ns no: el latido se escribe sin él."""
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        p = os.path.join(d, "timens_offsets")
        with open(p, "w") as f:
            f.write("monotonic 1000 500\nboottime 0 0\n")
        self.assertEqual(bpflsm.timens_monotonic_offset_ns(p), 1000 * 10 ** 9 + 500)
        self.assertEqual(bpflsm.timens_monotonic_offset_ns(os.path.join(d, "no")), 0)
        e, got = self.enforcer(), []
        e.mono_offset_ns = 1000 * 10 ** 9
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: got.append((fd, struct.unpack("<Q", v)[0]))), \
                mock.patch.object(bpflsm.time, "monotonic_ns", return_value=1500 * 10 ** 9):
            e.beat()
        self.assertEqual(got, [(16, 500 * 10 ** 9)])


class SetVM:
    """Lo justo para ejecutar sec_map_program: memoria por bytes, los mapas del conjunto y los ayudantes de _sec_who.
    Para al llegar a la marca de negación (deny) o a la salida con 0 (allow)."""
    M64 = (1 << 64) - 1

    def __init__(self, maps: dict, tables: dict, me: tuple, leader_start_ticks: int, off: dict):
        self.mem: dict[int, int] = {}
        self.maps, self.tables, self.me, self.off = maps, tables, me, off
        self.task, self.leader = 0x6000, 0x7000
        self.put(self.task + off["group_leader"], 8, self.leader)
        self.put(self.leader + off["start"], 8, leader_start_ticks * bpflsm.NSEC_PER_TICK)
        self.heap = 0x900000

    def put(self, addr, size, value):
        for i in range(size):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def get(self, addr, size):
        return sum(self.mem.get(addr + i, 0) << (8 * i) for i in range(size))

    def run(self, code: bytes, ctx: int) -> str:
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        deny_at = next(i for i, (op, regs, _o, imm) in enumerate(insns)
                       if op == 0xB7 and regs & 0xF == 7 and imm == bpflsm.MAPW_MARK)
        pc = 0
        for _ in range(5000):
            if pc == deny_at:
                return "deny"
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = imm & self.M64
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & self.M64
            elif op == 0x57:
                r[dst] &= imm & self.M64
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x67:
                r[dst] = (r[dst] << imm) & self.M64
            elif op == 0x4F:
                r[dst] |= r[src]
            elif op == 0x37:
                r[dst] //= imm
            elif op in (0x79, 0x61):
                r[dst] = self.get(r[src] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
            elif op in (0x7A, 0x62):
                self.put(r[dst] + off, 8 if op == 0x7A else 4, imm & self.M64)
            elif op == 0x18:
                r[dst] = ("map", imm)
                pc += 1
            elif op in (0x15, 0x55):
                if (r[dst] == (imm & self.M64)) == (op == 0x15):
                    pc += off
            elif op == 0x05:
                pc += off
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                return "allow" if r[0] == 0 else f"exit {r[0]}"
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")

    def helper(self, n, r):
        if n == bpflsm.HELPER_PID_TGID:
            return (self.me[0] << 32) | self.me[0]
        if n == bpflsm.HELPER_CURRENT_TASK:
            return self.task
        if n == bpflsm.HELPER_PROBE_READ_KERNEL:
            for i in range(r[2]):
                self.mem[r[1] + i] = self.mem.get(r[3] + i, 0)
            return 0
        if n == bpflsm.HELPER_MAP_LOOKUP:
            name = {v: k for k, v in self.maps.items()}[r[1][1]]
            ks = {"ids": 4, "occupied": 4, "who": 16}[name]
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(ks))
            val = self.tables[name].get(key)
            if val is None:
                return 0
            a, self.heap = self.heap, self.heap + 64
            for i, byte in enumerate(val):
                self.mem[a + i] = byte
            return a
        raise AssertionError(n)


class SetMapGuard(unittest.TestCase):
    """Comprobación de la revisión de gatepin: el programa del conjunto (bpf_map) ejecutado. Lo marcado IDS_ANY_FD
    (lo negado del gate) no se da a quien no está registrado, ni para leer; para leer, sí con el conjunto vacante (el
    gate siguiente lo lee antes de descartarlo). Un conjunto vacante nunca da un descriptor para escribir."""
    OFF = {"group_leader": 1, "start": 2, "map_id": 9}
    MAPS = {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8}
    ME, TICKS = (4242, 777), 777

    def decide(self, value, write, vacant, registered, mid=55):
        tables = {"ids": {struct.pack("<I", mid): struct.pack("<I", value)} if value else {},
                  "occupied": {} if vacant else {struct.pack("<I", 0): struct.pack("<I", 1)},
                  "who": {bpflsm.who_key(self.ME[0], bpflsm.ROLE_GATE, self.TICKS): struct.pack("<I", 1)}
                  if registered else {}}
        vm = SetVM(self.MAPS, tables, self.ME, self.TICKS, self.OFF)
        ctx, bmap = 0x1000, 0x2000
        vm.put(ctx, 8, bmap)
        vm.put(ctx + 8, 8, bpflsm.FMODE_WRITE_BIT if write else 0x1)
        vm.put(bmap + self.OFF["map_id"], 4, 55)
        return vm.run(bpflsm.sec_map_program(self.OFF, self.MAPS), ctx)

    def test_maps_outside_the_set_are_not_its_business(self):
        self.assertEqual(self.decide(0, True, False, False), "allow")

    def test_the_sets_own_maps_as_before(self):
        self.assertEqual(self.decide(1, False, False, False), "allow")     # leer: cualquiera
        self.assertEqual(self.decide(1, True, False, False), "deny")       # escribir: solo el registrado
        self.assertEqual(self.decide(1, True, False, True), "allow")
        self.assertEqual(self.decide(1, True, True, False), "deny")        # vacante: nadie escribe

    def test_the_gates_denials_not_even_for_reading(self):
        self.assertEqual(self.decide(bpflsm.IDS_ANY_FD, False, False, False), "deny")
        self.assertEqual(self.decide(bpflsm.IDS_ANY_FD, True, False, False), "deny")
        self.assertEqual(self.decide(bpflsm.IDS_ANY_FD, False, False, True), "allow")
        self.assertEqual(self.decide(bpflsm.IDS_ANY_FD, False, True, False), "deny")    # vacante: nadie, ni para leer
        self.assertEqual(self.decide(bpflsm.IDS_ANY_FD, True, True, False), "deny")     # (observación de la revisión)

    def test_without_the_gate_nobody_writes_its_maps_by_id(self):
        """V1: la política, las zonas y el latido no tienen ruta, pero se piden por id; con el gate muerto modguard ya
        no está y solo queda el programa del conjunto, que guarda lo que está en «ids»: los cinco mapas del gate."""
        e = bpflsm.Enforcer.__new__(bpflsm.Enforcer)
        e.protect_fd, e.denied_fd, e.zones_fd, e.hb_fd, e.by_fd = 13, 14, 15, 16, 17
        with mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 50 + fd}):
            ids = e.gate_ids()
        values = {name: (bpflsm.IDS_ANY_FD if name in bpflsm.GATE_DENIED else 1) for name in ids}
        for name in ("g_hb", "g_protect", "g_zones"):
            self.assertIn(name, ids)
            self.assertEqual(self.decide(values[name], write=True, vacant=False, registered=False), "deny", name)
            self.assertEqual(self.decide(values[name], write=True, vacant=True, registered=False), "deny", name)
            self.assertEqual(self.decide(values[name], write=False, vacant=False, registered=False), "allow", name)
            self.assertEqual(self.decide(values[name], write=True, vacant=False, registered=True), "allow", name)


class _Kernel:
    """Lo justo de bpf(2) para «ids» (tope MAX_IDS, E2BIG) y el orden de lo que pasa (como en la revisión)."""

    def __init__(self):
        self.maps: dict[int, dict] = {}
        self.cap: dict[int, int] = {}
        self.log: list[tuple] = []

    def map_update(self, fd, key, value):
        m = self.maps.setdefault(fd, {})
        if key not in m and len(m) >= self.cap.get(fd, 1 << 30):
            raise bpflsm.BpfError(errno.E2BIG, "Argument list too long")
        m[key] = value
        self.log.append(("update", fd, key))

    def map_delete(self, fd, key):
        self.log.append(("delete", fd, key))
        return self.maps.get(fd, {}).pop(key, None) is not None

    def map_items(self, fd, ks, vs, limit=0):
        return dict(self.maps.get(fd, {}))

    def obj_pin(self, fd, path):
        self.log.append(("pin", fd, os.path.basename(path)))

    def map_info(self, fd):
        return {"id": 1000 + fd}


class GateUsesTheSet(unittest.TestCase):
    PATH = "/sys/fs/bpf/arx-sec-1"
    IDS_FD = 50

    def setUp(self):
        self.k = _Kernel()
        self.stale = {"exists": False, "denials": []}
        for name in ("map_update", "map_delete", "map_items", "obj_pin", "map_info"):
            p = mock.patch.object(bpflsm, name, getattr(self.k, name))
            p.start()
            self.addCleanup(p.stop)
        for obj, name, fn in ((bpflsm, "drop_gate_pins", lambda path, names=None: self.k.log.append(("drop", path))),
                              (bpflsm, "stale_denials", lambda path: (self.k.log.append(("read", path)) or
                                                                       (self.stale["denials"], 7))),
                              (gate.os.path, "exists", lambda p: self.stale["exists"] if p.endswith("g_link") else
                               os.path.lexists(p)),
                              (gate, "service_cgroups", lambda skip=None, root=None: {4711: "web.service"})):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)
        own = {name: 900 + i for i, name in enumerate(bpflsm.SEC_MAPS + bpflsm.SEC_OPTIONAL + bpflsm.KEPT_IDS)}
        self.k.cap[self.IDS_FD] = bpflsm.MAX_IDS
        for mid in own.values():
            self.k.map_update(self.IDS_FD, struct.pack("<I", mid), struct.pack("<I", 1))
        self.sec = bpflsm.SecretGuard(self.PATH, {"ids": self.IDS_FD}, dict(own), True)
        self.g = gate.Gate.__new__(gate.Gate)
        self.g.keeper = mock.Mock(sec=self.sec)
        self.g.bpf_pin_why, self.g.bpf, self.g.bpf_pin_ids = None, None, {}
        self.g.bpf_denied, self.g.counts, self.g.zones = 0, {"denied": 0}, {}
        self.g.queue, self.g.written = __import__("collections").deque(), mock.Mock()

    def backend(self, n: int):
        e = bpflsm.Enforcer.__new__(bpflsm.Enforcer)
        base = 100 * n
        e.link_fd, e.prog_fd, e.protect_fd, e.denied_fd, e.zones_fd, e.hb_fd, e.by_fd = (base + i for i in range(1, 8))
        e.protected, e.zones, e.owed, e.pinned, e.mono_offset_ns = {}, set(), {}, None, 0
        e.close = lambda: None
        self.g.bpf = e
        return e

    def ids(self) -> set:
        return {struct.unpack("<I", k)[0] for k in self.k.maps[self.IDS_FD]}

    def test_ids_first_then_pinned(self):
        """G3: el id de lo negado entra en «ids» antes de que tenga ruta."""
        e = self.backend(1)
        self.g._bpf_pin()
        guarded = self.k.log.index(("update", self.IDS_FD, struct.pack("<I", 1000 + e.denied_fd)))
        pinned = self.k.log.index(("pin", e.link_fd, "g_link"))
        self.assertLess(guarded, pinned)
        self.assertEqual(e.pinned, self.PATH)
        self.assertIsNone(self.g.bpf_pin_why)

    def test_restarts_and_observe_prevent_cycles_never_fill_ids(self):
        """G2: N backends sobre el mismo conjunto (reinicios del gate, pasos de observar a prevenir): «ids» se queda
        en los seis del conjunto y el del backend de ahora, y cada uno queda guardado."""
        own = set(self.ids())
        for n in range(1, 12):
            e = self.backend(n)
            self.stale["exists"] = n > 1 and n % 2 == 0      # la mitad, tras la muerte de un gate (fijado ajeno)
            self.g._bpf_pin()
            self.assertIsNone(self.g.bpf_pin_why, n)
            self.assertEqual(self.ids(), own | {1000 + fd for fd in (e.denied_fd, e.by_fd, e.protect_fd,
                                                                    e.zones_fd, e.hb_fd)}, n)
            if n % 3 == 0:
                self.g._bpf_drop()                             # observar: lo fijado y su id, fuera
                self.assertEqual(self.ids(), own)
        self.assertLessEqual(len(self.k.maps[self.IDS_FD]), bpflsm.MAX_IDS)

    def test_the_set_and_two_gates_fit(self):
        """Lo del conjunto, lo que dura más que un gate y los backends del que se va y del que llega caben a la vez."""
        e = self.backend(1)
        e.zroots_fd, e.zdeep_fd = 108, 109
        with mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 1000 + fd, "max": bpflsm.MAX_IDS}):
            backend = len(e.gate_ids())
        self.assertEqual(backend, 7)
        own = len(set(bpflsm.SEC_MAPS + bpflsm.SEC_OPTIONAL + bpflsm.KEPT_IDS))
        self.assertLessEqual(own + 2 * backend, bpflsm.MAX_IDS)
        # y con lo que sigue en el núcleo sin gate (lo de ahora y lo que se releva) y algo en custodia
        kept_maps = 2 * len(gate.kept.MAP_NAMES) + len(custodybook.MAPS)
        self.assertLessEqual(own + 2 * backend + kept_maps, bpflsm.MAX_IDS)

    def test_a_failed_guard_is_undone_and_retried(self):
        e = self.backend(1)
        self.k.cap[self.IDS_FD] = len(self.k.maps[self.IDS_FD])     # «ids» lleno: no entra
        self.g._bpf_pin()
        self.assertIn("Argument list too long", self.g.bpf_pin_why)
        self.assertIs(self.g.keeper.ids_full, True)                  # el Keeper decide si hace falta otro conjunto
        self.assertIsNone(e.pinned)                                  # nada fijado sin guardar
        self.assertNotIn(("pin", e.link_fd, "g_link"), self.k.log)
        self.k.cap[self.IDS_FD] = bpflsm.MAX_IDS
        self.g._bpf_pin()                                            # la pasada siguiente lo consigue
        self.assertEqual(e.pinned, self.PATH)
        self.assertIsNone(self.g.bpf_pin_why)

    def test_what_a_dead_gate_denied_is_read_before_it_goes(self):
        """G4: lo que negó el núcleo sin gate llega a la cola de eventos (y de ahí al registro), antes de quitarlo."""
        self.stale.update(exists=True, denials=[{"cgroup": 4711, "n": 30, "ino": 99}])
        self.backend(1)
        self.g._bpf_pin()
        self.assertLess(self.k.log.index(("read", self.PATH)), self.k.log.index(("drop", self.PATH)))
        ev = list(self.g.queue)
        self.assertEqual((ev[0]["action"], ev[0]["count"], ev[0]["who"]["unit"]), ("denied", 30, "web.service"))
        self.assertIn("gate", ev[0]["why"])

    def test_a_user_session_comes_out_as_that_accounts_session(self):
        self.stale.update(exists=True, denials=[{"cgroup": 555, "n": 2, "ino": 9}])
        self.backend(1)
        with mock.patch.object(gate, "_cgroup_names", return_value={555: "user-1000.slice"}):
            self.g._bpf_pin()
        ev = list(self.g.queue)
        self.assertEqual(ev[0]["who"], {"kind": "session", "uid": 1000, "rule": "bpf-lsm"})

    def test_observe_mode_drops_a_previous_gates_pins_after_the_relay(self):
        """G6: el gate nuevo espera el relevo (sin conjunto) en la única llamada del arranque; en observar, el bucle
        lo quita en cuanto lo tiene."""
        self.g.mode, self.g.cfg, self.g.root, self.g.bpf_why = "observe", {}, None, None
        self.g.policy = mock.Mock(allow=[])
        self.g.keeper = mock.Mock(sec=None)
        self.g._bpf_pin()
        self.stale["exists"] = True
        self.g.keeper.sec = self.sec
        self.g.bpf_sync()
        self.assertIn(("drop", self.PATH), self.k.log)

    def test_without_the_set_it_lives_with_the_gate(self):
        e = self.backend(1)
        self.g.keeper = mock.Mock(sec=None)
        self.g._bpf_pin()
        self.assertIsNone(e.pinned)
        self.assertNotIn(("pin", e.link_fd, "g_link"), self.k.log)

    def test_leaving_with_permission_unpins_now_other_exits_keep_it(self):
        """Observación de la revisión: parar con la ventana de una cuenta (o quitar/bajar Arx, protección apagada) ya
        no deja el núcleo negando hasta el plazo; una muerte o una transacción del paquete, sí (con el plazo)."""
        for reason, kept in (("window", False), ("off", False), ("remove", False), ("package", True), (None, True)):
            self.k.log.clear()
            self.backend(1)
            self.g._bpf_pin()
            self.g.bpf_exit(reason)
            self.assertIsNone(self.g.bpf)
            self.assertEqual(("drop", self.PATH) not in self.k.log, kept, reason)


if __name__ == "__main__":
    unittest.main()

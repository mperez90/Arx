"""Un intérprete de las instrucciones BPF que ensambla bpflsm, para las pruebas: memoria por bytes, mapas de hash y las
funciones del núcleo que usan los programas de Arx.

    maps = {3: HashMap(4, 16, {clave: valor})}
    vm = VM(maps, pid=77, name=b"kernel/sysrq", value=b"1\\n")
    vm.put(CTX, struct.pack("<II", 1, 0))
    vm.run(codigo, CTX)      # lo que devuelve, con signo
"""
import errno
import struct

M64 = (1 << 64) - 1
CTX, TASK, STACK = 0x20000, 0x10000, 0x7F0000


class HashMap:
    def __init__(self, key: int, value: int, items: dict | None = None):
        self.key, self.value, self.items = key, value, dict(items or {})


class VM:
    def __init__(self, maps: dict, pid: int = 100, now: int = 10 ** 9, name: bytes = b"", value: bytes = b"",
                 comm: bytes = b"prueba", uid: int = 0, task: int = TASK, tid: int | None = None):
        self.mem: dict[int, int] = {}
        self.unset: set[int] = set()                        # lo de la pila que el programa no ha escrito
        self.maps, self.pid, self.now, self.name, self.value = maps, pid, now, name, value
        self.comm, self.uid, self.task, self.tid = comm, uid, task, pid if tid is None else tid
        self.heap, self.live, self.regs, self.cgroup = 0x800000, {}, 0, 4242
        self.calls: list[int] = []
        self.unreadable: set[int] = set()                   # direcciones que probe_read_kernel no puede leer

    def put(self, at: int, data: bytes) -> None:
        for i, c in enumerate(data):
            self.mem[at + i] = c
        self.unset.difference_update(range(at, at + len(data)))

    def get(self, at: int, n: int) -> bytes:
        if not self.unset.isdisjoint(range(at, at + n)):
            raise AssertionError(f"r10{at - STACK} se lee sin haberlo escrito")
        return bytes(self.mem.get(at + i, 0) for i in range(n))

    def items(self, fd: int) -> dict:
        """Lo que hay en un mapa, con lo que el programa escribió en sus valores por puntero."""
        m = self.maps[fd]
        return {k: self.get(self.live[(fd, k)], m.value) if (fd, k) in self.live else v for k, v in m.items.items()}

    def run(self, code: bytes, ctx: int = CTX, limit: int = 20000) -> int:
        r = [0] * 11
        r[1], r[10], pc = ctx, STACK, 0
        self.unset = set(range(STACK - 512, STACK))         # lo que se lee de la pila, antes se escribió
        insns = [struct.unpack("<BBhi", code[i:i + 8]) for i in range(0, len(code), 8)]
        for _ in range(limit):
            op, regs, off, imm = insns[pc]
            d, s = regs & 15, regs >> 4
            pc += 1
            size = {0x79: 8, 0x61: 4, 0x69: 2, 0x71: 1}.get(op)
            if size:
                self._there((r[s] + off) & M64)
                r[d] = int.from_bytes(self.get((r[s] + off) & M64, size), "little")
            elif op == 0x18:
                r[d] = (imm & 0xFFFFFFFF) | ((insns[pc][3] & 0xFFFFFFFF) << 32) if s == 0 else imm
                pc += 1
            elif op in (0x63, 0x7B, 0x62, 0x7A):
                n = 4 if op in (0x63, 0x62) else 8
                self._there((r[d] + off) & M64)
                self.put(r[d] + off, ((r[s] if op in (0x63, 0x7B) else imm) & ((1 << 8 * n) - 1)).to_bytes(n, "little"))
            elif op == 0xDB:
                self._there((r[d] + off) & M64)
                self.put(r[d] + off, ((int.from_bytes(self.get(r[d] + off, 8), "little") + r[s]) & M64).to_bytes(8, "little"))
            elif op & 7 == 7:
                r[d] = self._alu(op, r[d], r[s], imm)
            elif op == 0x05:
                pc += off
            elif op == 0x95:
                return r[0] - (1 << 64) if r[0] >> 63 else r[0]
            elif op == 0x85:
                self.calls.append(imm)
                r[0] = self._call(imm, r) & M64
                r[1:6] = [0xDEAD] * 5                       # el núcleo no conserva r1-r5
            elif op & 7 in (5, 6):
                if self._jump(op, r[d], r[s] if op & 8 else imm & M64):
                    pc += off
            else:
                raise AssertionError(f"op {op:#x}")
        raise AssertionError("bucle")

    @staticmethod
    def _there(at: int) -> None:
        """Un puntero que puede ser nulo (lo de un mapa, un campo de una estructura) se mira antes de usarlo."""
        if not 0x1000 <= at < 1 << 63:
            raise AssertionError(f"dirección {at:#x}")

    @staticmethod
    def _alu(op: int, a: int, src: int, imm: int) -> int:
        x = src if op & 8 else imm & M64
        return {0x07: a + x, 0x17: a - x, 0x27: a * x, 0x37: a // x if x else 0, 0x47: a | x, 0x57: a & x, 0x67: a << (x & 63),
                0x77: a >> (x & 63), 0xA7: a ^ x, 0xB7: x}[op & 0xF7] & M64

    @staticmethod
    def _jump(op: int, a: int, x: int) -> bool:
        if op & 7 == 6:
            a, x = a & 0xFFFFFFFF, x & 0xFFFFFFFF
        return {0x10: a == x, 0x50: a != x, 0x20: a > x, 0x30: a >= x, 0x40: bool(a & x)}[op & 0xF0]

    def _call(self, fn: int, r: list) -> int:
        if fn == 1:                                         # map_lookup_elem
            m = self.maps[r[1]]
            k = self.get(r[2], m.key)
            if k not in m.items:
                return 0
            if (r[1], k) not in self.live:
                self.heap += 256
                self.live[(r[1], k)] = self.heap
                self.put(self.heap, m.items[k])
            return self.live[(r[1], k)]
        if fn == 2:                                         # map_update_elem
            m = self.maps[r[1]]
            k = self.get(r[2], m.key)
            if r[4] == 1 and k in m.items:                  # BPF_NOEXIST
                return -errno.EEXIST
            m.items[k] = self.get(r[3], m.value)
            return 0
        if fn == 5:
            return self.now
        if fn == 14:
            return self.pid << 32 | self.tid
        if fn == 15:
            return self.uid << 32 | self.uid
        if fn == 16:
            self.put(r[1], self.comm[:15].ljust(16, b"\0"))
            return 0
        if fn in (35, 158):
            return self.task
        if fn == 80:                                        # get_current_cgroup_id
            return self.cgroup
        if fn == 175:                                       # task_pt_regs
            return self.regs
        if fn == 113 and r[3] < 0x1000:                     # una dirección que no se puede leer
            return -14
        if fn == 113:                                       # probe_read_kernel
            if r[3] in self.unreadable:
                return -14
            self.put(r[1], self.get(r[3], r[2]))
            return 0
        if fn == 115:                                       # probe_read_kernel_str
            there = r[3] >= 0x1000 and r[3] not in self.unreadable
            text = self.get(r[3], r[2] - 1).split(b"\0")[0] + b"\0" if there else b""
            self.put(r[1], text or bytes(r[2]))
            return len(text) or -14
        if fn in (101, 103):                                # sysctl_get_name, sysctl_get_new_value
            text = self.name if fn == 101 else self.value
            self.put(r[2], text[:r[3] - 1].ljust(r[3], b"\0") if fn == 101 or len(text) >= r[3] else text.ljust(r[3], b"\0"))
            return len(text) if len(text) < r[3] else -7
        raise AssertionError(f"helper {fn}")

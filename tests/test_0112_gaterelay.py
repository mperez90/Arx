"""0.1.2 · gatepin: el relevo del gate durante una actualización del paquete, y los mapas del gate que nacen guardados.

Una actualización del paquete no deja el conjunto fijado de la autoprotección sin nadie: el guardián, antes de irse,
deja registrado el relevo (gaterelay), que mantiene el backend fijado y su latido, apunta lo negado y se lo pasa al gate
nuevo cuando lo comprueba. Si el relevo no se puede dejar, el backend deja de negar antes de que el guardián se vaya.
Y los objetos BPF que crea Arx no se dan por su id a nadie de fuera mientras nacen (modguard, revisión Z2).

Sin núcleo: los programas en un intérprete por bytes (el del conjunto y el del guardián de módulos) y la lógica con
bpf(2) simulado. Con núcleo: lab/gatepin-lab.sh (la reinstalación con sondas y el arranque en frío).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import arxprog, bpflsm, gate, gaterelay, keepguard, modguard, selfprotect, treeops  # noqa: E402

SET = "/sys/fs/bpf/arx-sec-77"


def setUpModule():
    """El estado del relevo (/run/arx/gate-relay.json) es del servidor: pasadas como root, estas pruebas dejaban ahí el
    suyo y el Arx que se instalara después lo leía como el de una actualización de verdad."""
    d = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(d.cleanup)
    for f in (gaterelay.read_state, gaterelay.write_state):
        p = mock.patch.object(f, "__defaults__", (os.path.join(d.name, "gate-relay.json"),))
        p.start()
        unittest.addModuleCleanup(p.stop)


class ByteVM:
    """Memoria por bytes y el subconjunto de eBPF que usan el programa del conjunto y el del guardián de módulos.
    `deny_mark`: la instrucción «mov r7, marca» de la cola que niega (sec_*), o None para mirar el valor de salida."""
    M64 = (1 << 64) - 1

    def __init__(self, maps: dict, tables: dict, keysize: dict, pid: int, deny_mark=None, task=None):
        self.mem: dict[int, int] = {}
        self.maps, self.tables, self.keysize, self.pid, self.deny_mark = maps, tables, keysize, pid, deny_mark
        self.task = task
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
        deny_at = None
        if self.deny_mark is not None:
            deny_at = next(i for i, (op, regs, _o, imm) in enumerate(insns)
                           if op == 0xB7 and regs & 0xF == 7 and imm == self.deny_mark)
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
            elif op == 0x6F:
                r[dst] = (r[dst] << r[src]) & self.M64
            elif op == 0x4F:
                r[dst] |= r[src]
            elif op == 0x1F:
                r[dst] = (r[dst] - r[src]) & self.M64
            elif op == 0x37:
                r[dst] //= imm
            elif op in (0x79, 0x61):
                r[dst] = self.get(r[src] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
            elif op in (0x7A, 0x62):
                self.put(r[dst] + off, 8 if op == 0x7A else 4, imm & self.M64)
            elif op == 0xDB:
                self.put(r[dst] + off, 8, self.get(r[dst] + off, 8) + r[src])
            elif op == 0x18:
                r[dst] = ("map", imm)
                pc += 1
            elif op in (0x15, 0x55):
                if (r[dst] == (imm & self.M64)) == (op == 0x15):
                    pc += off
            elif op in (0x16, 0x56):
                if (r[dst] & 0xFFFFFFFF == imm & 0xFFFFFFFF) == (op == 0x16):
                    pc += off
            elif op == 0x1D:
                if r[dst] == r[src]:
                    pc += off
            elif op == 0x5D:
                if r[dst] != r[src]:
                    pc += off
            elif op == 0x2D:
                if r[dst] > r[src]:
                    pc += off
            elif op == 0x45:
                if r[dst] & imm & self.M64:
                    pc += off
            elif op == 0x25:
                if r[dst] > (imm & self.M64):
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

    def _name(self, ref):
        return {v: k for k, v in self.maps.items()}[ref[1]]

    def helper(self, n, r):
        if n == bpflsm.HELPER_PID_TGID:
            return (self.pid << 32) | self.pid
        if n == bpflsm.HELPER_CURRENT_TASK:
            return self.task[0]
        if n == bpflsm.HELPER_PROBE_READ_KERNEL:
            for i in range(r[2]):
                self.mem[r[1] + i] = self.mem.get(r[3] + i, 0)
            return 0
        if n == bpflsm.HELPER_UID_GID:
            return 0
        if n == bpflsm.HELPER_COMM:
            for i in range(r[2]):
                self.mem[r[1] + i] = 0
            return 0
        name = self._name(r[1])
        key = bytes(self.mem.get(r[2] + i, 0) for i in range(self.keysize[name]))
        if n == bpflsm.HELPER_MAP_LOOKUP:
            val = self.tables.setdefault(name, {}).get(key)
            if val is None:
                return 0
            a, self.heap = self.heap, self.heap + 64
            for i, byte in enumerate(val):
                self.mem[a + i] = byte
            return a
        if n == bpflsm.HELPER_MAP_UPDATE:
            self.tables.setdefault(name, {})[key] = bytes(self.mem.get(r[3] + i, 0) for i in range(8))
            return 0
        if n == bpflsm.HELPER_KTIME:
            return 0
        raise AssertionError(n)


class TheSetWhileTheRelayHoldsIt(unittest.TestCase):
    """El programa del conjunto, ejecutado, con el relevo registrado (rol de guardián) y el gate y el guardián idos:
    el relevo pide los mapas del gate (el latido para escribir, lo negado para leerlo y vaciarlo); nadie de fuera pide
    ninguno, ni quita lo fijado (el backend incluido): el conjunto no está vacante."""
    OFF = {"group_leader": 1, "start": 2, "map_id": 9, "i_ino": 64, "i_sb": 40, "s_dev": 16, "d_inode": 48,
           "tgid": 24, "i_generation": 72}
    MAPS = {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8}
    KEYS = {"who": 16, "ids": 4, "occupied": 4, "pins": 16, "tries": 4, "files": 16}
    RELAY, OUTSIDER, GATE, TICKS = 5150, 6660, 7770, 4321
    HB, DENIED = 61, 62
    gate_alive = False

    def tables(self):
        return {"ids": {struct.pack("<I", self.HB): struct.pack("<I", 1),
                        struct.pack("<I", self.DENIED): struct.pack("<I", bpflsm.IDS_ANY_FD)},
                "occupied": {struct.pack("<I", 0): struct.pack("<I", 1)},
                "who": {bpflsm.who_key(self.RELAY, bpflsm.ROLE_RELAY, self.TICKS): struct.pack("<I", 1),
                        bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS): struct.pack("<I", 1)}
                if self.gate_alive else
                {bpflsm.who_key(self.RELAY, bpflsm.ROLE_RELAY, self.TICKS): struct.pack("<I", 1)},
                "pins": {bpflsm.file_key(9, 1234): struct.pack("<I", 1)}}

    def vm(self, pid, mark):
        task, leader = 0x6000, 0x7000
        vm = ByteVM(self.MAPS, self.tables(), self.KEYS, pid, deny_mark=mark, task=[task])
        vm.put(task + self.OFF["group_leader"], 8, leader)
        vm.put(leader + self.OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK)
        return vm

    def map_fd(self, pid, mid, write):
        vm = self.vm(pid, bpflsm.MAPW_MARK)
        ctx, bmap = 0x1000, 0x2000
        vm.put(ctx, 8, bmap)
        vm.put(ctx + 8, 8, bpflsm.FMODE_WRITE_BIT if write else 0x1)
        vm.put(bmap + self.OFF["map_id"], 4, mid)
        return vm.run(bpflsm.sec_map_program(self.OFF, self.MAPS), ctx)

    def unlink(self, pid):
        vm = self.vm(pid, bpflsm.PIN_MARK)
        ctx, d, sb = 0x1000, 0x3000, 0x4000
        vm.put(ctx, 8, d)
        vm.put(d + self.OFF["i_ino"], 8, 1234)
        vm.put(d + self.OFF["i_sb"], 8, sb)
        vm.put(sb + self.OFF["s_dev"], 4, 9)
        return vm.run(bpflsm.sec_pin_program(self.OFF, self.MAPS), ctx)

    def signal(self, sender, sig, target=None, mark=None):
        """task_kill (sig) o ptrace_access_check (mark = modo) del remitente al destino (el relevo por omisión)."""
        target = self.RELAY if target is None else target
        vm = self.vm(sender, None)
        ctx, p, leader = 0x1000, 0x5000, 0x5800
        vm.put(ctx, 8, p)
        vm.put(p + self.OFF["tgid"], 4, target)
        vm.put(p + self.OFF["group_leader"], 8, leader)
        vm.put(leader + self.OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK)
        if mark is None:
            vm.put(ctx + 16, 8, sig)
            return vm.run(bpflsm.sec_kill_program(self.OFF, self.MAPS), ctx)
        vm.put(ctx + 8, 8, mark)
        return vm.run(bpflsm.sec_ptrace_program(self.OFF, self.MAPS), ctx)

    def test_nobody_outside_kills_or_stops_the_relay(self):
        for sig in (9, 19, 1, 10, 6):                    # SIGKILL, SIGSTOP, SIGHUP, SIGUSR1, SIGABRT
            self.assertEqual(self.signal(self.OUTSIDER, sig), "deny", sig)
            self.assertEqual(self.signal(1, sig), "deny", sig)              # tampoco pid 1 (systemctl kill)

    def test_what_it_decides_itself_reaches_it(self):
        for sig in (15, 2, 0, 17):                       # SIGTERM y SIGINT (StopPolicy), inofensivas
            self.assertEqual(self.signal(self.OUTSIDER, sig), "allow", sig)

    def test_registered_ones_and_other_targets_are_not_its_business(self):
        self.gate_alive = True
        self.assertEqual(self.signal(self.GATE, 9), "allow")              # el gate registrado
        self.gate_alive = False
        self.assertEqual(self.signal(self.OUTSIDER, 9, target=4444), "allow")   # otro proceso cualquiera
        self.assertEqual(self.signal(self.RELAY, 9), "allow")             # él mismo

    def test_a_kernel_that_refuses_the_relay_guard_still_gets_the_set(self):
        """Si el núcleo no acepta task_kill/ptrace del conjunto, el conjunto se crea igual (sus secretos guardados)."""
        loaded = []

        def prog_load(code, hook, name):
            if name in (b"arx_sec_kill", b"arx_sec_ptrace"):
                raise bpflsm.BpfError(22, "Invalid argument")
            loaded.append(name)
            return 100 + len(loaded), ""
        off = dict(self.OFF, open=1, unlink=1, rename=1, umount=1, map=1, kill=1, ptrace=1, f_inode=3, mnt_sb=8)
        with mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 50), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 7}), \
                mock.patch.object(bpflsm, "map_update", lambda *a: None), \
                mock.patch.object(bpflsm, "prog_load", prog_load), \
                mock.patch.object(bpflsm, "attach", lambda fd: fd + 1000):
            g = bpflsm.SecretGuard.create((1, 2), pin=False)
        self.assertNotIn("l_kill", g.fds)
        self.assertIn("l_map", g.fds)
        self.assertEqual(len(loaded), 5)

    def test_nobody_outside_attaches_to_it(self):
        self.assertEqual(self.signal(self.OUTSIDER, 0, mark=bpflsm.PTRACE_MODE_ATTACH), "deny")
        self.assertEqual(self.signal(self.OUTSIDER, 0, mark=0x01), "allow")     # leer (ps, /proc/<pid>/exe)

    def test_the_relay_gets_the_gate_maps(self):
        self.assertEqual(self.map_fd(self.RELAY, self.HB, write=True), "allow")
        self.assertEqual(self.map_fd(self.RELAY, self.DENIED, write=True), "allow")

    def test_nobody_outside_gets_them(self):
        self.assertEqual(self.map_fd(self.OUTSIDER, self.HB, write=True), "deny")
        self.assertEqual(self.map_fd(self.OUTSIDER, self.DENIED, write=False), "deny")   # ni para leer

    def test_nobody_removes_what_is_pinned(self):
        """Lo fijado en el directorio del conjunto (g_link incluido): ni el de fuera ni el relevo (no es el gate);
        solo el gate registrado, cuando lo adopte."""
        self.assertEqual(self.unlink(self.OUTSIDER), "deny")
        self.assertEqual(self.unlink(self.RELAY), "deny")


class _Maps:
    """bpf(2) simulado: mapas por descriptor."""

    def __init__(self):
        self.m: dict[int, dict] = {}
        self.log: list = []

    def update(self, fd, key, value):
        self.m.setdefault(fd, {})[key] = value
        self.log.append(("update", fd, key))

    def delete(self, fd, key):
        self.log.append(("delete", fd, key))
        return self.m.get(fd, {}).pop(key, None) is not None

    def items(self, fd, ks, vs, limit=0):
        return dict(self.m.get(fd, {}))


SET2 = "/sys/fs/bpf/arx-sec-99"


class GuardianLeavesTheRelay(unittest.TestCase):
    """Revisión H2: relevo para todos los conjuntos donde el guardián está registrado y que se quedarían sin nadie, y
    solo para los que el núcleo guarda de verdad."""
    ME = (900, 55)
    FDS = {SET: (31, 32), SET2: (41, 42)}

    def setUp(self, sets=(SET,)):
        self.k = _Maps()
        mine = bpflsm.who_key(self.ME[0], bpflsm.ROLE_GUARD, self.ME[1])
        for path in sets:
            who, occ = self.FDS[path]
            self.k.update(who, mine, b"\1\0\0\0")
            self.k.update(occ, struct.pack("<I", 0), b"\1\0\0\0")
        self.calls: list = []
        self.fake: dict = {}
        fds = {os.path.join(p, n): fd for p, (w, o) in self.FDS.items() for n, fd in (("who", w), ("occupied", o))}
        for obj, name, fn in (
                (bpflsm, "secret_sets", lambda root=None: list(sets)),
                (bpflsm, "obj_get", lambda path, flags=0: fds[path]),
                (bpflsm, "map_update", self.k.update), (bpflsm, "map_delete", self.k.delete),
                (bpflsm, "map_items", self.k.items),
                (selfprotect, "_stat", lambda pid: (1, self.ME[1]) if pid == self.ME[0] else (1, 99)),
                (selfprotect.os, "getpid", lambda: self.ME[0]),
                (selfprotect.os, "close", lambda fd: None),
                (selfprotect, "probe_outsider", lambda path: self.fake.get(path)),
                (selfprotect, "_set_not_arx_seen", lambda path, why: self.calls.append(("not arx", path))),
                (selfprotect, "_release_gate_backend", lambda path: self.calls.append(("release", path))),
                (selfprotect, "_relay_failed", lambda paths, why: self.calls.append(("failed", why))),
                (selfprotect, "_guard_registered", lambda path: path in sets),
                (treeops, "_left", list(treeops._left)), (treeops, "_known", list(treeops._known))):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def leave(self, why, relay, unwanted=None):
        def start(sets):
            self.calls.append(("start", sorted(sets)))
            if relay is None:
                for who in sets.values():
                    self.k.update(who, bpflsm.who_key(4242, bpflsm.ROLE_RELAY, 7), b"\1\0\0\0")
            return relay
        with mock.patch.object(selfprotect, "_start_relay", start), \
                mock.patch.object(selfprotect, "_relay_unwanted", lambda: unwanted):
            selfprotect.guardian_leave_secrets(why)

    def test_an_update_leaves_the_relay_and_never_a_vacant_set(self):
        self.leave("package", None)
        self.assertEqual(self.calls, [("start", [SET])])
        self.assertEqual(list(self.k.m[31]), [bpflsm.who_key(4242, bpflsm.ROLE_RELAY, 7)])   # el relevo
        self.assertIn(struct.pack("<I", 0), self.k.m[32])                                  # ocupado

    def test_every_set_that_would_be_left_empty(self):
        self.setUp(sets=(SET, SET2))
        self.leave("package", None)
        self.assertEqual(self.calls, [("start", sorted([SET, SET2]))])
        for occ in (32, 42):
            self.assertIn(struct.pack("<I", 0), self.k.m[occ])

    def test_a_set_the_kernel_does_not_guard_gets_nothing(self):
        self.setUp(sets=(SET, SET2))
        self.fake[SET2] = "gives its maps to who is not registered"
        self.leave("package", None)
        self.assertEqual(self.calls, [("not arx", SET2), ("start", [SET])])

    def test_a_set_someone_else_alive_still_holds_needs_no_relay(self):
        self.k.update(31, bpflsm.who_key(77, bpflsm.ROLE_GATE, 5), b"\1\0\0\0")
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 5) if pid == 77 else
                               ((1, self.ME[1]) if pid == self.ME[0] else None)):
            self.leave("package", None)
        self.assertEqual(self.calls, [])
        self.assertIn(struct.pack("<I", 0), self.k.m[32])

    def test_a_dead_holder_does_not_hold_it(self):
        """Lab de relevo: un gate que salió sin dejar su registro (el tope de la parada) no sujeta el conjunto; sin el
        relevo, el gate nuevo de la actualización lo esperaba hasta reiniciar."""
        self.k.update(31, bpflsm.who_key(77, bpflsm.ROLE_GATE, 5), b"\1\0\0\0")          # ya no vive
        self.leave("package", None)
        self.assertEqual(self.calls, [("start", [SET])])

    def test_without_the_relay_the_backend_stops_denying_before_the_guardian_goes(self):
        self.leave("package", "systemd-run: failed")
        self.assertEqual(self.calls, [("start", [SET]), ("release", SET), ("failed", "systemd-run: failed")])
        self.assertNotIn(struct.pack("<I", 0), self.k.m[32])                               # vacante

    def test_removing_or_going_back_needs_no_relay(self):
        for what in ("removal", "downgrade"):
            self.setUp()
            self.calls.clear()
            self.leave("package", None, unwanted=what)
            self.assertEqual(self.calls, [("release", SET)], what)       # sin relevo y sin «falló»

    def test_a_transaction_it_cannot_read_is_said(self):
        self.leave("package", None, unwanted="transaction: OSError")
        self.assertEqual(self.calls, [("release", SET), ("failed", "transaction: OSError")])

    def test_other_exits_do_not_leave_a_relay(self):
        for why in ("shutdown", "unlocked", "off", None):
            self.calls.clear()
            self.setUp()
            self.leave(why, None)
            self.assertEqual(self.calls, [], why)


class ProbeOutsider(unittest.TestCase):
    """El guardián está registrado: lo prueba un hijo suyo, que no lo está. Uno de Arx le niega escribir en «who»."""

    def probe(self, rc, listed=True):
        selfprotect._probe_cache.clear()
        with mock.patch.object(selfprotect.os, "stat", lambda p: mock.Mock(st_ino=5)), \
                mock.patch.object(selfprotect.runcmd, "run", lambda cmd, **kw: mock.Mock(returncode=rc)), \
                mock.patch.object(selfprotect, "_guarded_idents", lambda: [("/s/gate-totp.json", (1, 2))]), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 9), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0:
                                  {bpflsm.file_key(1, 2): b"\1\0\0\0"} if listed else {}), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            return selfprotect.probe_outsider(SET)

    def test_a_real_set_refuses_the_child(self):
        self.assertIsNone(self.probe(selfprotect.errno.EPERM))

    def test_one_that_gives_it_its_maps_is_not_arx(self):
        self.assertEqual(self.probe(0), "gives its maps to who is not registered")

    def test_one_that_does_not_guard_the_secrets(self):
        self.assertEqual(self.probe(selfprotect.errno.EPERM, listed=False), "does not guard the secrets file")

    def test_the_child_knows_nothing_of_arx(self):
        self.assertNotIn("arx", selfprotect._PROBE_CHILD)


class SetNotArx(unittest.TestCase):
    """Lo que prueba el gate desde sí mismo: sin registrar, el núcleo le niega escribir en «who» y abrir el fichero
    de los secretos; registrado, le da las dos cosas."""

    def check(self, registered, who_writable, file_opens, listed=True, totp=True, tpmkey=None):
        """`tpmkey`: None sin tpm-auth.key; «listed» o «unlisted» con ella (en el conjunto, o no)."""
        def obj_get(path, flags=0):
            if path.endswith("/who") and not flags and not who_writable:
                raise bpflsm.BpfError(selfprotect.errno.EPERM, "Operation not permitted")
            return 9

        def open_(path, flags, *a):
            if not file_opens:
                raise PermissionError(selfprotect.errno.EPERM, "Operation not permitted")
            return 10

        def idents():
            return ([("/s/gate-totp.json", (1, 2))] if totp else []) + \
                ([("/s/tpm-auth.key", (1, 3))] if tpmkey else [])
        keys = ({bpflsm.file_key(1, 2): b"\1\0\0\0"} if listed else {}) | \
            ({bpflsm.file_key(1, 3): b"\1\0\0\0"} if tpmkey == "listed" else {})
        with mock.patch.object(bpflsm, "obj_get", obj_get), \
                mock.patch.object(selfprotect, "_guarded_idents", idents), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: keys), \
                mock.patch.object(selfprotect.os, "open", open_), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect, "_set_shape_why", lambda path, who_ino=None: None):   # pinroot: aparte
            return selfprotect.set_not_arx(SET, registered)

    def test_a_real_set_before_and_after(self):
        self.assertIsNone(self.check(False, who_writable=False, file_opens=False))
        self.assertIsNone(self.check(True, who_writable=True, file_opens=True))

    def test_a_fabricated_set(self):
        self.assertEqual(self.check(False, who_writable=True, file_opens=False),
                         "gives its maps to who is not registered")
        self.assertEqual(self.check(True, who_writable=True, file_opens=False),
                         "the secrets file does not open while registered")     # lo guarda otro conjunto, el de verdad
        self.assertEqual(self.check(False, who_writable=False, file_opens=False, listed=False),
                         "does not guard the secrets file")

    def test_the_tpm_key_it_guards_proves_it_too(self):
        """rev-gatepin14 (U2): con otro fichero de secretos (puesto con todo parado: el conjunto no lo lista), el
        conjunto de verdad sigue guardando tpm-auth.key: es de Arx, y el relevo lo pasa."""
        self.assertIsNone(self.check(False, who_writable=False, file_opens=False, listed=False, tpmkey="listed"))
        self.assertEqual(self.check(False, who_writable=False, file_opens=False, listed=False, tpmkey="unlisted"),
                         "does not guard the secrets file")

    def test_what_it_guards_is_the_secrets_file_and_the_tpm_key(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}):
            from arx import tpmseal
            for p in (selfprotect._totp_path(), tpmseal.auth_path()):
                open(p, "w").close()
            got = [os.path.basename(p) for p, _i in selfprotect._guarded_idents()]
        self.assertEqual(got, ["gate-totp.json", "tpm-auth.key"])

    def test_without_a_secrets_file_the_maps_decide(self):
        self.assertIsNone(self.check(False, who_writable=False, file_opens=True, totp=False))

    def test_only_set_names(self):
        self.assertEqual(selfprotect.set_not_arx("/tmp/x", False), "name")


class HandSet(unittest.TestCase):
    """El contrato del paso (RELAY_CONTRACT): el gate prueba el conjunto sin estar registrado, después se le registra
    y lo adopta. El guardián (tras un reinicio del gate) y el relevo (tras una actualización) lo hacen igual."""
    WHO = 31

    def run_with(self, probe, handover, state=None):
        k = _Maps()
        gk = bpflsm.who_key(777, bpflsm.ROLE_GATE, 88)
        k.update(self.WHO, gk, b"\1\0\0\0")                                    # de un intento anterior
        seen = []

        def ask(req, timeout=3.0):
            if req["op"] == "secrets_state":
                return state or {}
            seen.append((req["op"], gk in k.m.get(self.WHO, {}), req.get("contract")))
            return probe if req["op"] == "secrets_probe" else handover
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(selfprotect, "set_ids", lambda path: {"who": 1}), \
                mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete):
            got = selfprotect.hand_set(SET, self.WHO, 777, ask=ask)
        return got, seen, gk in k.m.get(self.WHO, {})

    def test_probe_unregistered_then_register_and_hand_over(self):
        got, seen, reg = self.run_with({"ok": True}, {"ok": True})
        self.assertTrue(got["ok"])
        self.assertEqual(seen, [("secrets_probe", False, selfprotect.RELAY_CONTRACT),
                                ("secrets_handover", True, selfprotect.RELAY_CONTRACT)])
        self.assertTrue(reg)

    def test_a_probe_that_fails_registers_nothing(self):
        got, seen, reg = self.run_with({"ok": False, "why": "gives its maps to who is not registered"}, {"ok": True})
        self.assertEqual((got["ok"], [s[0] for s in seen], reg), (False, ["secrets_probe"], False))

    def test_a_refused_handover_takes_the_registration_back(self):
        got, _seen, reg = self.run_with({"ok": True}, {"ok": False, "why": "not probed"})
        self.assertEqual((got["why"], reg), ("not probed", False))

    def test_lab13_a_gate_that_already_holds_it_is_not_unregistered(self):
        """lab13/14: el gate que ya tiene ese conjunto y lo lee no se quita de «who» para probarlo otra vez."""
        got, seen, reg = self.run_with({"ok": False, "why": "has a set"}, {"ok": True},
                                       state={"set": SET, "totp_wait": False, "registered": True})
        self.assertEqual((got["ok"], seen, reg), (True, [], True))

    def test_lab13_its_own_set_refused_keeps_it_registered(self):
        got, _seen, reg = self.run_with({"ok": False, "why": "has a set"}, {"ok": True},
                                        state={"set": SET, "totp_wait": True})
        self.assertEqual((got["ok"], reg), (False, True))

    def test_its_own_set_that_cannot_be_adopted_yet_keeps_it_registered(self):
        got, _seen, reg = self.run_with({"ok": True}, {"ok": False, "why": "does not open the secrets"},
                                        state={"set": SET, "totp_wait": True})
        self.assertEqual((got["ok"], reg), (False, True))

    def test_two_sets_that_guard_the_same_secrets_end_in_one(self):
        """The gate made its own set while the earlier one still guarded the secrets: it reads them only when it is
        registered in both, whatever the order in which the guardian offers them."""
        for first, second in ((SET, SET2), (SET2, SET)):
            k = _Maps()
            fds = {SET: 31, SET2: 32}
            gk = bpflsm.who_key(777, bpflsm.ROLE_GATE, 88)
            k.update(fds[SET], gk, b"\1\0\0\0")         # its own, registered when it made it
            has = {"set": SET}

            def ask(req, timeout=3.0):
                if req["op"] == "secrets_state":
                    return {"set": has["set"], "totp_wait": has["set"] == SET}
                if req["op"] == "secrets_probe":
                    return {"ok": gk not in k.m.get(fds[req["path"]], {})}
                if any(gk not in k.m.get(fd, {}) for fd in fds.values()):
                    return {"ok": False, "why": "the kernel does not give it the secrets"}
                has["set"] = SET2
                return {"ok": True}
            with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                    mock.patch.object(selfprotect, "set_ids", lambda path: {"who": 1}), \
                    mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete):
                for _ in range(2):
                    if any(selfprotect.hand_set(p, fds[p], 777, ask=ask).get("ok") for p in (first, second)):
                        break
            self.assertEqual(has["set"], SET2, first)

    def test_lab13_the_guardian_hands_over_one_at_a_time(self):
        import threading
        import time
        inside, most = [0], [0]

        def slow(st):
            inside[0] += 1
            most[0] = max(most[0], inside[0])
            time.sleep(0.05)
            inside[0] -= 1
        with mock.patch.object(selfprotect, "_try_handover_locked", slow):
            ts = [threading.Thread(target=selfprotect._try_handover, args=({},)) for _ in range(4)]
            [t.start() for t in ts]
            [t.join() for t in ts]
        self.assertEqual(most[0], 1)


class Lab13TheGateGetsItsSetBack(unittest.TestCase):
    """lab13/14: un gate con su conjunto que perdió el registro lo recupera del guardián, y mientras no fija encima de
    lo del gate anterior (EEXIST)."""

    def keeper(self, waiting=True, registered=False):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.state_lock = __import__("threading").RLock()
        k.events = []
        k.sec = mock.Mock(path=SET)
        k.totp_wait = waiting
        k.auth = {}
        k._registered = lambda: registered
        return k

    def test_its_own_set_can_be_probed_again_while_it_cannot_read_it(self):
        k = self.keeper()
        with mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: None):
            self.assertTrue(k._probe_set({"path": SET, "contract": selfprotect.RELAY_CONTRACT})["ok"])

    def test_another_set_still_never(self):
        k = self.keeper()
        got = k._probe_set({"path": SET2, "contract": selfprotect.RELAY_CONTRACT})
        self.assertEqual(got["why"], "has a set")

    def test_pinning_waits_for_the_registration(self):
        from arx.modules import gate as gate_
        g = gate_.Gate.__new__(gate_.Gate)
        g.keeper = mock.Mock(sec=mock.Mock(path=SET, pinned=True))
        g.bpf = mock.Mock(pinned=None)
        g.bpf.pin_into = lambda path: self.fail("fijó encima: EEXIST")
        g._drop_stale_pins = lambda sec: (_ for _ in ()).throw(PermissionError(1, "Operation not permitted"))
        g._bpf_pin()
        self.assertEqual(g.bpf_pin_why, "waiting: not registered in the set yet")


class TheContract(unittest.TestCase):
    """Lo que un relevo de esta versión espera de un gate futuro, fijado aquí: si cambia, esta prueba lo dice."""

    def test_the_gate_understands_this_relay(self):
        self.assertIn(selfprotect.RELAY_CONTRACT, selfprotect.RELAY_CONTRACTS)

    def test_the_gate_unit_launches_what_the_relay_checks(self):
        text = gate.unit_text("/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz")
        line = next(ln for ln in text.splitlines() if ln.startswith("ExecStart="))
        argv = line.split("=", 1)[1].split()
        from arx.modules import service
        self.assertEqual(arxprog.command_of(argv), ((service.PACKAGED_PYZ,), ["gate", "run"]))

    def test_a_probe_with_another_contract_is_refused(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = None
        k.lock = __import__("threading").Lock()
        k.events = []
        self.assertEqual(k._probe_set({"path": SET, "contract": 999})["why"], "contract")


PLAIN = ("python3", "/usr/lib/arx/arx.pyz", "gate", "relay", "--set", SET)


def ran_as(argv, pid) -> str:
    """Lo que dice systemd de la orden de una unidad y del proceso que lanzó para ella."""
    return "{ path=/usr/bin/%s ; argv[]=%s ; pid=%s ; }" % (argv[0], " ".join(argv), pid)


class WhatSystemdStarted(unittest.TestCase):
    """El relevo: el proceso y la orden los dice systemd; la de /proc tiene que ser la misma."""

    def ask(self, shown, argv=PLAIN, pid=4242, born=99.97, began=100.0, slept=0.0):
        times = {"InactiveExitTimestampMonotonic": str(int(began * 1e6))} if began else {}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ExecStart": shown, **times} if shown
                               else {}), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, int(born * 100)) if born else None), \
                mock.patch.object(selfprotect, "_clk_tck", lambda: 100), \
                mock.patch.object(selfprotect, "_suspended", lambda: slept):
            return selfprotect._started_as_relay(pid, list(argv))

    def test_the_same_process_and_the_same_order(self):
        self.assertTrue(self.ask(ran_as(PLAIN, 4242)))
        self.assertTrue(self.ask(ran_as(("/usr/bin/env", *PLAIN), 4242)))   # `env` lanza lo que sigue
        self.assertTrue(self.ask(ran_as(PLAIN, 4242).replace(" pid=", " ignore_errors=no ; start_time=[n/a] ; pid=")))

    def test_after_a_daemon_reload_it_was_born_with_its_unit(self):
        """systemd ya no dice el proceso de la orden (pid=0): cuenta cuándo nació."""
        for kw, want in (({}, True), ({"born": 99.02}, True), ({"born": 98.9}, False), ({"born": 100.0}, True),
                         ({"born": 100.3}, False), ({"born": 100.3, "slept": 5.0}, True), ({"born": 0}, False),
                         ({"began": 0}, False)):
            self.assertIs(self.ask(ran_as(PLAIN, 0), **kw), want, kw)
        self.assertTrue(self.ask(ran_as(PLAIN, 4242), born=300.0))          # con su proceso, eso basta

    def test_anything_else_is_not_the_relay(self):
        self.assertFalse(self.ask(ran_as(PLAIN, 4243)))
        self.assertFalse(self.ask(ran_as(("python3", "/tmp/x.py"), 4242)))
        self.assertFalse(self.ask(ran_as((*PLAIN, "--set", SET2), 4242)))
        self.assertFalse(self.ask(ran_as(PLAIN, 4242) + " " + ran_as(PLAIN, 4242)))
        self.assertFalse(self.ask(""))                                      # systemd no contesta
        self.assertFalse(self.ask("{ path=/x ; argv[]=" + " ".join(PLAIN) + " ; }"))
        gate_run = PLAIN[:2] + ("gate", "run")
        self.assertFalse(self.ask(ran_as(gate_run, 4242), argv=gate_run))

    def test_who_the_relay_is(self):
        shown, other = [ran_as(PLAIN, 4242)], [None]
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: 4242), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ExecStart": shown[0]}), \
                mock.patch.object(selfprotect, "_arx_argv", lambda pid: list(PLAIN)), \
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: other[0]):
            self.assertEqual(selfprotect._relay_main(), 4242)
            other[0] = "environment: PYTHONPATH"
            self.assertIsNone(selfprotect._relay_main())
            other[0], shown[0] = None, ran_as(("python3", "/usr/lib/arx/otra.py"), 4242)
            self.assertIsNone(selfprotect._relay_main())


class StartRelay(unittest.TestCase):
    """_start_relay: systemd-run (hasta READY) fuera de la transacción del apagado (M4), con el resumen del .pyz del
    paquete aceptado (M3); el proceso comprobado, su registro en cada conjunto y que diga que los sujeta."""
    WHO = {SET: 31, SET2: 41}

    def run_with(self, rc=0, argv=("python3", "/usr/lib/arx/arx.pyz", "gate", "relay", "--set", SET), cgroup=None,
                 states=None, sets=(SET,), other=None, started=None):
        k = _Maps()
        stopped, cmds = [], []
        states = list(states or [{"pid": 4242, "phase": "holding"}])
        cg = cgroup or selfprotect._unit_cgroup(gaterelay.UNIT)

        def run(cmd, **kw):
            cmds.append(cmd)
            return mock.Mock(returncode=rc, stderr="nope", stdout="")
        with mock.patch.object(gate, "_main_exec", lambda: "/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz"), \
                mock.patch.object(selfprotect, "accepted_pyz_digest", lambda: ("sha256", "ab" * 32)), \
                mock.patch.object(selfprotect.runcmd, "run", run), \
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: 4242), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props:
                                  {"ExecStart": started or ran_as(argv, 4242)}), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 77)), \
                mock.patch.object(selfprotect, "_arx_argv", lambda pid: list(argv)), \
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: other), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cg), \
                mock.patch.object(gaterelay, "read_state", lambda path=None: states.pop(0) if len(states) > 1
                                  else states[0]), \
                mock.patch.object(selfprotect, "_stop_relay", lambda: stopped.append(1)), \
                mock.patch.object(selfprotect.time, "sleep", lambda s: None), \
                mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(selfprotect.os, "unlink", lambda p: None):
            why = selfprotect._start_relay({p: self.WHO[p] for p in sets})
        return why, k.m, stopped, cmds

    def test_registered_in_every_set_when_it_holds(self):
        why, maps, stopped, cmds = self.run_with(sets=(SET, SET2))
        self.assertIsNone(why)
        key = bpflsm.who_key(4242, bpflsm.ROLE_RELAY, 77)
        self.assertEqual((list(maps[31]), list(maps[41])), ([key], [key]))
        self.assertFalse(stopped)
        cmd = cmds[0]
        self.assertIn("DefaultDependencies=no", cmd)                       # M4: como el gate
        self.assertEqual(cmd[cmd.index("--pyz-digest") + 1], "sha256:" + "ab" * 32)
        self.assertEqual([cmd[i + 1] for i, a in enumerate(cmd) if a == "--set"], [SET, SET2])

    def test_not_registered_if_it_is_not_the_relay(self):
        for kw in ({"argv": ("python3", "/tmp/x.py")}, {"argv": ("python3", "/usr/lib/arx/arx.pyz", "gate", "relay")},
                   {"argv": ("python3", "/usr/lib/arx/arx.pyz", "gate", "relay", "--set", SET, "--x", "1")},
                   {"other": "environment: PYTHONPATH"}, {"started": ran_as(("python3", "/tmp/x.py"), 4242)},
                   {"started": ran_as(PLAIN, 4243)}):
            why, maps, stopped, _ = self.run_with(**kw)
            self.assertEqual((why, maps.get(31, {}), bool(stopped)), ("unverified", {}, True), kw)

    def test_out_again_if_it_does_not_hold(self):
        why, maps, stopped, _ = self.run_with(states=[{"pid": 4242, "phase": "failed", "why": "hold: EPERM"}])
        self.assertIn("did not hold", why)
        self.assertEqual((maps.get(31), bool(stopped)), ({}, True))

    def test_systemd_run_failing(self):
        why, maps, _stopped, _ = self.run_with(rc=1)
        self.assertTrue(why.startswith("systemd-run"))
        self.assertEqual(maps.get(31, {}), {})


class AcceptedPyzDigest(unittest.TestCase):
    """M3: el resumen del .pyz sale del paquete que el guardián aceptó para apartarse (no de lo que haya en disco)."""

    def setUp(self):
        from arx.modules import upgrade_permit
        self.addCleanup(upgrade_permit.forget_snapshots)   # R7: las copias no se quedan en el temporal

    @staticmethod
    def deb(path, pyz=b"PK-programa"):
        import io
        import lzma
        import tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo("./usr/lib/arx/arx.pyz")
            info.size = len(pyz)
            tf.addfile(info, io.BytesIO(pyz))
        data = lzma.compress(buf.getvalue())
        out = bytearray(b"!<arch>\n")
        for name, body in (("debian-binary", b"2.0\n"), ("control.tar.xz", lzma.compress(b"")),
                           ("data.tar.xz", data)):
            out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(body):<10}`\n".encode() + body
            if len(body) & 1:
                out += b"\n"
        with open(path, "wb") as f:
            f.write(out)

    def accept(self, *paths):
        """Lo que deja StopPolicy al aceptar la transacción: las copias de una sola lectura."""
        from arx.modules import upgrade_permit
        snaps = [upgrade_permit.snapshot(p) for p in paths]
        return mock.patch.dict(selfprotect._ACCEPTED, {"snaps": snaps, "at": __import__("time").monotonic()})

    def test_from_the_package_of_the_transaction(self):
        import hashlib
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "arx.deb")
            self.deb(path)
            with self.accept(path):
                got = selfprotect.accepted_pyz_digest()
        self.assertEqual(got, ("sha256", hashlib.sha256(b"PK-programa").hexdigest()))

    def test_without_an_accepted_package_it_says_why(self):
        with mock.patch.dict(selfprotect._ACCEPTED, {"snaps": [], "at": float("-inf")}):
            self.assertEqual(selfprotect.accepted_pyz_digest(), "the package that was accepted is not known")

    def test_n4_the_package_changed_after_it_was_checked_does_not_count(self):
        """N4: el resumen sale de los bytes que se leyeron (y cuya firma se comprobó), no de otra lectura por ruta."""
        import hashlib
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path, other = os.path.join(d, "arx_0.1.2_all.deb"), os.path.join(d, "otro.deb")
            self.deb(path, b"el programa que firmo el mantenedor")
            self.deb(other, b"otro programa")
            with self.accept(path):
                os.replace(other, path)                 # cambiado después de la comprobación
                got = selfprotect.accepted_pyz_digest()
        self.assertEqual(got, ("sha256", hashlib.sha256(b"el programa que firmo el mantenedor").hexdigest()))

    def test_n4_two_arx_packages_in_the_transaction_give_no_proof(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a_arx.deb"), os.path.join(d, "b_arx.deb")
            self.deb(a, b"uno")
            self.deb(b, b"dos")
            with self.accept(a, b):
                self.assertEqual(selfprotect.accepted_pyz_digest(), "more than one Arx package in the transaction")

    def test_n4_stale_acceptance_does_not_count(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "arx.deb")
            self.deb(path)
            with self.accept(path), mock.patch.dict(selfprotect._ACCEPTED, {"at": -1e9}):
                self.assertEqual(selfprotect.accepted_pyz_digest(), "the package that was accepted is not known")


class RelayAtWork(unittest.TestCase):
    """El relevo: late, apunta lo negado, pasa el conjunto al gate comprobado (hand_set) y sale; o se va con una
    parada aceptada dejando de latir."""
    WHO, OCC, HB, DENIED, FILES = 41, 42, 43, 44, 45

    def setUp(self):
        self.k = _Maps()
        self.key = bpflsm.who_key(5150, bpflsm.ROLE_RELAY, 3)
        self.k.update(self.WHO, self.key, b"\1\0\0\0")
        self.k.update(self.OCC, struct.pack("<I", 0), b"\1\0\0\0")
        self.written: list = []
        self.denials: list = []
        for obj, name, fn in ((bpflsm, "map_update", self.k.update), (bpflsm, "map_delete", self.k.delete),
                              (bpflsm, "map_items", self.k.items),
                              (bpflsm, "_elem", lambda cmd, fd, key, value=None, flags=0:
                               self.k.m.get(fd, {}).get(key)),
                              (bpflsm, "take_denials", lambda fd, by=None, owed=None: [self.denials.pop(0)] if self.denials else []),
                              (gate, "_cgroup_names", lambda root=None: {4711: "web.service", 4712: "user-1001.slice"}),
                              (gate, "_append_events", lambda items, path=None: self.written.extend(items)),
                              (gate, "_kernel_paths", lambda items: items),
                              (gaterelay, "write_state", lambda st, path=None: None)):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)
        self.r = gaterelay.Relay([SET], self.key, {"since": 1000.0}, ("sha256", "ab"))
        h = self.r.holds[0]
        h.who, h.occ, h.hb, h.denied, h.files = self.WHO, self.OCC, self.HB, self.DENIED, self.FILES

    def test_it_keeps_beating(self):
        self.r.beat()
        beat = struct.unpack("<Q", self.k.m[self.HB][struct.pack("<I", 0)])[0]
        self.assertLess(abs(beat - __import__("time").monotonic_ns()), 10 ** 9)

    def test_what_the_kernel_denies_goes_to_the_gate_log(self):
        self.denials[:] = [{"cgroup": 4711, "n": 2, "ino": 99, "uid": 33, "owner": 33},
                           {"cgroup": 4711, "n": 1, "ino": 99, "uid": None, "owner": None}, {"cgroup": 4712, "n": 1, "ino": 98}]
        self.assertEqual(self.r.drain() + self.r.drain() + self.r.drain(), 4)
        self.assertEqual([e["who"] for e in self.written],
                         [{"kind": "service", "unit": "web.service", "rule": "bpf-lsm", "uid": 33},
                          {"kind": "service", "unit": "web.service", "rule": "bpf-lsm"},
                          {"kind": "session", "uid": 1001, "rule": "bpf-lsm"}])
        self.assertTrue(all(e["action"] == "denied" and e["relay"] for e in self.written))
        self.assertIn("durante la sustitución del gate", self.written[0]["why"])
        self.assertEqual(self.r.gap()["n"], 4)
        self.assertEqual(self.r.gap()["units"], {"web.service": 3, "uid 1001": 1})

    def hand(self, ok=True):
        def hand_set(path, who_fd, gate_pid, ask=None, extra=None):
            self.handed = (path, gate_pid, extra)
            if ok:
                self.k.delete(self.WHO, self.key)     # el gate adopta y en su repaso quita al relevo de «who»
                return {"ok": True}
            return {"ok": False, "why": "not probed"}
        return mock.patch.object(selfprotect, "hand_set", hand_set)

    def test_hands_the_set_to_the_verified_gate_and_finishes(self):
        self.denials[:] = [{"cgroup": 4711, "n": 2, "ino": 7}]
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: None), \
                mock.patch.object(gaterelay, "verify_gate", lambda pid, expect, seen=None: None), self.hand():
            self.assertEqual(self.r.step(2000.0), "done")
        self.assertEqual(self.handed[0], SET)
        self.assertEqual(self.handed[2]["gap"]["n"], 2)

    def test_the_other_sets_stay_held_by_the_gate(self):
        h2 = gaterelay.Hold(SET2)
        h2.who, h2.occ, h2.files = 51, 52, 53
        self.k.update(51, self.key, b"\1\0\0\0")
        self.r.holds.append(h2)
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(gaterelay.os.path, "exists", lambda p: p == SET + "/g_link"), self.hand():
            self.assertTrue(self.r.handover(777))
        self.assertEqual(list(self.k.m[51]), [bpflsm.who_key(777, bpflsm.ROLE_GATE, 88)])

    def test_while_the_gate_takes_it_the_phase_says_so(self):
        phases = []
        with mock.patch.object(selfprotect, "hand_set", lambda *a, **kw: phases.append(self.r.state["phase"])
                               or {"ok": False, "why": "no answer"}):
            self.r.state["phase"] = "holding"
            self.assertFalse(self.r.handover(777))
        self.assertEqual((phases, self.r.state["phase"]), (["handing"], "holding"))

    def test_without_proof_nothing_is_handed_and_it_says_so(self):
        alarms, told = [], []
        self.r.alarm = lambda why, text: alarms.append(why)
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: None), \
                mock.patch.object(gaterelay, "verify_gate", lambda pid, expect, seen=None: "no proof: the package "
                                  "file is not known"), \
                mock.patch.object(gaterelay.Relay, "tell_gate", lambda self, *a: told.append(a)), \
                mock.patch.object(selfprotect, "hand_set", lambda *a, **kw: self.fail("handed")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(self.r.step(2000.0))
        self.assertEqual(alarms, ["proof"])
        self.assertEqual(list(self.k.m[self.WHO]), [self.key])
        self.assertEqual(told, [(777, 88, "no proof: the package file is not known")], "N2: se lo dice al gate")

    def step_at(self, now, stat=(1, 88), verify="mounts: other"):
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: stat), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: None), \
                mock.patch.object(gaterelay, "verify_gate", lambda pid, expect, seen=None: verify), self.hand():
            return self.r.step(now)

    def test_the_gate_from_before_the_upgrade_is_waited_out(self):
        """El gate de antes sigue hasta que el paquete lo para: que no pase la comprobación no es un aviso."""
        out = io.StringIO()
        self.r.alarm = lambda *a: self.fail("alarm")
        with mock.patch.object(gaterelay.Relay, "tell_gate", lambda self, *a: self.fail("told")), \
                contextlib.redirect_stdout(out), mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)):
            self.r.note_gate_before()
            self.assertEqual(self.r.before, (777, 88))
            self.assertIsNone(self.step_at(2000.0))
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(self.step_at(2020.0, verify=None), "done", "el mismo programa, con su prueba: lo toma")

    def test_another_gate_after_it_is_told_as_always(self):
        told, alarms = [], []
        self.r.before = (777, 88)
        self.r.alarm = lambda why, text: alarms.append(why)
        with mock.patch.object(gaterelay.Relay, "tell_gate", lambda self, *a: told.append(a)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(self.step_at(2000.0, stat=(1, 99)))
        self.assertEqual((alarms, told), (["proof"], [(777, 99, "mounts: other")]))

    def test_the_accounts_wait_for_the_gate_from_before(self):
        served = []
        self.r.before, self.r.accounts_next = (777, 88), 100.0
        self.r.serve_accounts = lambda: served.append(1)
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)):
            self.r.accounts_turn(100.0)
        self.assertEqual((served, self.r.state["accounts"]), ([], "gate"))
        with mock.patch.object(selfprotect, "_stat", lambda pid: None):
            self.r.accounts_turn(101.0)              # se fue: sin esperar más
        self.assertEqual(served, [1])

    def test_accounts_that_cannot_be_served_are_tried_again_a_few_times(self):
        served = []
        self.r.accounts_next = 0.0
        self.r.serve_accounts = lambda: served.append(1)
        for now in range(0, 200):
            self.r.accounts_turn(float(now))
        self.assertEqual(len(served), gaterelay.ACCOUNTS_TRIES)

    def test_what_the_accounts_miss_is_read_again_and_said(self):
        calls = []
        k = mock.Mock(totp_wait=True, state_lock=__import__("threading").RLock())
        k._recheck_auth.side_effect = lambda: calls.append(k._auth_recheck_at)

        def load():
            k.totp_wait = len(calls) < 2
        k._load_held.side_effect = load
        self.r.keeper, self.r.accounts_next = k, 0.0
        self.r.accounts_turn(0.0)
        self.assertEqual(self.r.state["accounts"], "waiting")
        self.r.accounts_turn(1.0)
        self.assertEqual(calls, [0.0], "cada ACCOUNTS_RETRY_S")
        self.r.accounts_turn(gaterelay.ACCOUNTS_RETRY_S)
        self.assertEqual((calls, self.r.state["accounts"]), ([0.0, 0.0], "ready"))

    def test_leaving_stops_the_backend_and_vacates(self):
        self.r.leave("shutdown")
        beat = struct.unpack("<Q", self.k.m[self.HB][struct.pack("<I", 0)])[0]
        self.assertEqual(beat, bpflsm.BEAT_RELEASED)
        self.assertEqual(self.k.m[self.WHO], {})
        self.assertNotIn(struct.pack("<I", 0), self.k.m[self.OCC])

    def test_it_only_thinks_it_was_taken_off_when_the_kernel_says_so(self):
        def raising(err):
            def f(*a, **kw):
                raise bpflsm.BpfError(err, os.strerror(err))
            return f
        with mock.patch.object(bpflsm, "_elem", raising(2)):
            self.assertFalse(self.r.registered())
        with mock.patch.object(bpflsm, "_elem", raising(5)):
            self.assertTrue(self.r.registered())

    def test_its_cgroup_files_go_into_the_set_and_out_again(self):
        h = self.r.holds[0]
        inodes = {}
        with mock.patch.object(selfprotect, "_cg_stat", lambda p, ns=True: mock.Mock(st_dev=7,
                                                                           st_ino=inodes.setdefault(p, len(inodes)))):
            h.guard_cgroup("/system.slice/arx-gate-relay.service")
        self.assertEqual(len(self.k.m[self.FILES]), len(gaterelay.CG_FILES) + len(gaterelay.CG_PARENT_FILES))
        h.unguard_cgroup()
        self.assertEqual(self.k.m[self.FILES], {})

    def test_released_beat_means_the_pinned_program_allows(self):
        """La resta sin signo del programa (ahora − latido) con el latido «en el futuro» pasa del plazo."""
        now = 5 * 10 ** 9
        self.assertGreater((now - bpflsm.BEAT_RELEASED) % (1 << 64), bpflsm.GATE_GRACE_NS)


class RelayDecides(unittest.TestCase):
    """Se va solo por lo que dejaría irse al guardián, salvo: un apagado solo al final (M4) y una actualización nunca."""

    def decide(self, why, targets, final=False):
        policy = mock.Mock(decide=lambda: why)
        from arx.modules import upgrade_permit
        with mock.patch.object(upgrade_permit, "transaction_packages", lambda strict=False: targets), \
                mock.patch.object(gaterelay, "final_shutdown", lambda: final):
            return gaterelay.decide(policy)

    def test_an_update_does_not_make_it_leave(self):
        self.assertIsNone(self.decide("package", [("/var/cache/apt/archives/arx.deb", "0.1.3")]))

    def test_removing_arx_with_the_permit_does(self):
        self.assertEqual(self.decide("package", []), "remove")

    def test_a_shutdown_only_at_its_end(self):
        self.assertIsNone(self.decide("shutdown", []))                    # se puede cancelar: sigue
        self.assertEqual(self.decide("shutdown", [], final=True), "shutdown")

    def test_window_off_and_refusals(self):
        for why in ("unlocked", "off", None):
            self.assertEqual(self.decide(why, []), why)

    def test_the_end_of_a_shutdown(self):
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda proc="/proc": True):
            self.assertTrue(gaterelay.final_shutdown())


class RelayChecksTheGate(unittest.TestCase):
    """M3: el .pyz, con el resumen calculado en el propio relevo, contra el del paquete aceptado; sin con qué
    comprobarlo, no pasa."""
    PYZ, EXE = "/usr/lib/arx/arx.pyz", "/usr/bin/python3.12"

    IDENT = (1, 2, 3, 4, 5)

    def check(self, digest="ab", expect=("sha256", "ab"), interp=None, tampered=None, foreign=((), ()),
              seen_since=150.0, started_ticks=20000, idents=None, seen=True, changed=True,
              argv=("python3", "-I", "-S", PYZ, "gate", "run")):
        """`seen_since`: desde cuándo (reloj de arranque) ve el relevo el .pyz sin cambios; el gate nació a los
        started_ticks / 100 s del arranque. `idents`: las identidades que da el .pyz en cada stat (antes y después del
        resumen)."""
        ids = list(idents or [self.IDENT, self.IDENT])
        with mock.patch.object(selfprotect, "_ambiguous", {}), mock.patch.object(selfprotect, "_forged", {}), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: True), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: foreign), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda pid: tampered), \
                mock.patch.object(selfprotect, "_exe_argv", lambda pid: (self.EXE, list(argv))), \
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: interp if strict else None), \
                mock.patch.object(gaterelay, "file_digest", lambda path, algo: digest), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, started_ticks)), \
                mock.patch.object(gaterelay.os, "sysconf", lambda name: 100), \
                mock.patch.object(gaterelay, "file_ident", lambda path: ids.pop(0) if ids else self.IDENT):
            return gaterelay.verify_gate(777, expect, (self.IDENT, seen_since, changed) if seen else None)

    def test_the_program_of_the_accepted_package_passes(self):
        self.assertIsNone(self.check())

    def test_another_program_does_not(self):
        self.assertIn("program changed", self.check(digest="cd"))

    def test_nothing_to_check_against_does_not_pass(self):
        self.assertEqual(self.check(expect="the package file is not known"), "no proof: the package file is not known")

    def test_an_interpreter_without_proof_does_not_pass(self):
        self.assertEqual(self.check(interp=arxprog.PENDING),
                         "no proof: the package of its interpreter is not verified yet")
        self.assertEqual(self.check(interp=arxprog.REPLACED),
                         "no proof: its interpreter was replaced after it started")
        self.assertEqual(self.check(interp="interpreter: /usr/bin/python3.12 is not as its package installed it"),
                         "interpreter: /usr/bin/python3.12 is not as its package installed it")

    def test_nor_another_program_or_order(self):
        for argv in (("python3", "-I", "-S", "/usr/lib/arx/arx.pyz.new", "gate", "run"),
                     ("python3", "-c", "x", self.PYZ, "gate", "run"), ("python3", self.PYZ, "gate", "run", "--x"),
                     ("python3", self.PYZ, "guard"), ()):
            self.assertEqual(self.check(argv=argv), "program", argv)

    def test_program_swapped_after_the_gate_started(self):
        # el relevo ve la identidad de ahora desde los 500 s; el gate nació a los 200 s (con otro fichero)
        self.assertIn("after the gate started", self.check(seen_since=500.0))

    def test_n4_by_boot_clock_and_identity_not_wall_clock(self):
        """N4: nada de ctime contra hora de pared: la identidad del fichero (con su ctime en ns, que pone el núcleo) y
        desde cuándo la ve el relevo en el reloj de arranque."""
        self.assertIsNone(self.check(seen_since=199.9))
        self.assertIn("no proof", self.check(seen=False))
        self.assertIn("no proof", self.check(idents=[(9, 9, 9, 9, 9), (9, 9, 9, 9, 9)]))   # lo visto era otro
        self.assertEqual(self.check(seen_since=500.0, changed=False),
                         "no proof: the gate started before the relay was watching its program")
        self.assertIn("while it was being checked", self.check(idents=[self.IDENT, (1, 2, 3, 4, 6)]))
        import inspect
        self.assertNotIn("st_ctime ", inspect.getsource(gaterelay.code_ok))

    def test_n4_the_relay_watches_the_program(self):
        r = gaterelay.Relay([SET], b"k" * 16, {})
        with mock.patch.object(gaterelay, "file_ident", lambda path: (1, 1, 1, 1, 1)), \
                mock.patch.object(gaterelay, "_boottime", lambda: 10.0):
            r.observe_pyz()
        with mock.patch.object(gaterelay, "file_ident", lambda path: (1, 1, 1, 1, 1)), \
                mock.patch.object(gaterelay, "_boottime", lambda: 20.0):
            r.observe_pyz()
        self.assertEqual(r.pyz_seen, ((1, 1, 1, 1, 1), 10.0, False), "sin cambios: desde la primera vez")
        with mock.patch.object(gaterelay, "file_ident", lambda path: (1, 1, 1, 1, 2)), \
                mock.patch.object(gaterelay, "_boottime", lambda: 30.0):
            r.observe_pyz()
        self.assertEqual(r.pyz_seen, ((1, 1, 1, 1, 2), 30.0, True))

    def test_the_same_criterion_as_the_guardians_handover(self):
        self.assertEqual(self.check(foreign=(["/run/systemd/system/arx-gate.service.d/x.conf"], [])), "foreign")
        self.assertEqual(self.check(tampered="ld.so.preload"), "ld.so.preload")

    def test_the_digest_is_computed_here(self):
        import hashlib
        import tempfile
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"programa")
            f.flush()
            self.assertEqual(gaterelay.file_digest(f.name, "sha256"), hashlib.sha256(b"programa").hexdigest())

    def test_the_digest_argument(self):
        self.assertEqual(gaterelay.parse_digest("sha256:AB"), ("sha256", "ab"))
        self.assertEqual(gaterelay.parse_digest("none:the_package_file_is_not_known"),
                         "the package file is not known")


class TheGateTakesItFromTheRelay(unittest.TestCase):
    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events = []
        k.sec = None
        return k

    def test_only_the_main_process_of_the_relay_unit_registered_in_that_set(self):
        reg, other, asked = {bpflsm.who_key(5150, bpflsm.ROLE_RELAY, 3)}, [None], []
        order = [("/usr/bin/env", "python3", "-I", "/usr/lib/arx/arx.pyz", "gate", "relay", "--set", SET)]
        with mock.patch.dict(selfprotect._relays_seen, clear=True), \
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: 5150), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ExecStart": ran_as(order[0], 5150)}), \
                mock.patch.object(selfprotect, "_arx_argv", lambda pid: ["python3", "-I", "/usr/lib/arx/arx.pyz", "gate", "relay", "--set", SET]), \
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: other[0]), \
                mock.patch.object(selfprotect, "refresh_soon", lambda: asked.append(1)), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 3)), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 9), \
                mock.patch.object(bpflsm, "_elem", lambda cmd, fd, key, value=None, flags=0:
                                  b"\1\0\0\0" if key in reg else None), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            self.assertTrue(selfprotect.relay_sender(5150, SET))
            self.assertEqual(list(selfprotect._relays_seen), [(5150, 3)])   # y queda anotado cuál es
            self.assertFalse(selfprotect.relay_sender(5151, SET))           # no es el proceso principal
            self.assertFalse(selfprotect.relay_sender(5150, "/tmp/x"))      # no es un conjunto
            self.assertEqual(asked, [])
            other[0] = arxprog.PENDING                                      # su intérprete, aún por comprobar
            self.assertFalse(selfprotect.relay_sender(5150, SET))
            self.assertEqual(asked, [1])
            other[0], usual = None, order[0]
            order[0] = ("/usr/bin/python3", "/tmp/x.py")                    # la de su unidad es otra
            self.assertFalse(selfprotect.relay_sender(5150, SET))
            order[0] = usual
            self.assertTrue(selfprotect.relay_sender(5150, SET))
            for argv in (["/tmp/evil"], ["python3", "-I", "/usr/lib/arx/arx.pyz", "gate", "run"], None):
                with mock.patch.object(selfprotect, "_arx_argv", lambda pid: argv):
                    self.assertFalse(selfprotect.relay_sender(5150, SET), argv)

    def test_a_gate_with_a_set_never_takes_another(self):
        """H1: ni por el socket ni por un paso pendiente."""
        k = self.keeper()
        k.sec = mock.Mock(path="/sys/fs/bpf/arx-sec-1")
        k._handover = {"path": SET, "ids": {}}
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(bpflsm.SecretGuard, "adopt", lambda *a, **kw: self.fail("adopted")), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_drop_unlocked", lambda: None):
            k._load_held = lambda: None
            k._establish_secrets()
        self.assertEqual(k.sec.path, "/sys/fs/bpf/arx-sec-1")
        self.assertIsNone(k._handover)

    def test_a_probe_offering_another_set_to_a_gate_with_one_is_said(self):
        k = self.keeper()
        k.sec = mock.Mock(path="/sys/fs/bpf/arx-sec-1")
        got = k._probe_set({"path": SET, "contract": selfprotect.RELAY_CONTRACT})
        self.assertEqual(got["why"], "has a set")
        self.assertEqual(k.events[0]["action"], "self_handover_refused")

    def test_it_adopts_only_what_it_probed_and_what_the_kernel_shows_as_arx(self):
        k = self.keeper()
        with mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: None):
            self.assertEqual(k._handover_proof({"path": SET}), "not probed")
            self.assertTrue(k._probe_set({"path": SET, "contract": selfprotect.RELAY_CONTRACT})["ok"])
            self.assertIsNone(k._handover_proof({"path": SET}))
        with mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: "gives its maps to who is not "
                               "registered"):
            k2 = self.keeper()
            got = k2._probe_set({"path": SET, "contract": selfprotect.RELAY_CONTRACT})
        self.assertFalse(got["ok"])
        self.assertEqual(k2.events[0]["action"], "self_set_not_arx")

    def test_a_set_it_cannot_look_at_yet_is_said_only_if_it_lasts(self):
        k, now = self.keeper(), [1000.0]
        why = [f"{selfprotect.UNSURE}: l_open"]

        def ask(path=SET):
            return k._probe_set({"path": path, "contract": selfprotect.RELAY_CONTRACT})
        long = selfprotect.UNSURE_WAIT_MAX_S
        with mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: why[0]), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: now[0]):
            for _ in range(5):
                self.assertEqual((ask()["ok"], ask(SET2)["why"]), (False, why[0]))
                now[0] += 2.0
            self.assertEqual(k.events, [])
            now[0] += long + 1.0                # otra duda, mucho después: empieza de nuevo
            ask()
            self.assertEqual(k.events, [])
            while now[0] < 1000.0 + 3 * long:
                now[0] += 2.0
                ask()
            self.assertIn("could not be checked", k.events[0]["why"])
            why[0], k.events = None, []
            self.assertTrue(ask()["ok"])
            why[0] = f"{selfprotect.UNSURE}: l_open"
            ask()
            self.assertEqual(k.events, [])      # se pudo mirar entre medias
            why[0] = "foreign l_open"           # lo que sí se sabe, a la primera
            ask()
            self.assertEqual([e["why"] for e in k.events], ["foreign l_open"])

    def test_what_the_earlier_gate_still_denies_is_waited_for(self):
        """The ids of its set are hidden until its last beat expires: that time does not count as doubt, and it has an end."""
        from arx.modules import kept
        k, now, denies = self.keeper(), [1000.0], [True]
        with mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: f"{selfprotect.UNSURE}: l_claim"), \
                mock.patch.object(kept, "still_denying", lambda path: denies[0]), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: now[0]):
            def until(t):
                while now[0] < t:
                    now[0] += 2.0
                    k._probe_set({"path": SET, "contract": selfprotect.RELAY_CONTRACT})
                    lasts.append(k._doubt_lasts(SET))
            lasts = []
            until(1300.0)
            denies[0] = False
            until(1300.0 + selfprotect.UNSURE_WAIT_MAX_S - 4)
            self.assertEqual((k.events, any(lasts)), ([], False))
            until(1300.0 + selfprotect.UNSURE_WAIT_MAX_S + 6)
            self.assertEqual((len(k.events) > 0, lasts[-1]), (True, True))
            k, denies[0], start = self.keeper(), True, now[0]     # and one that never stops denying is not waited for for ever
            until(start + kept.LINEAGE_WAIT_S + selfprotect.UNSURE_WAIT_MAX_S + 6)
            self.assertEqual((len(k.events) > 0, lasts[-1]), (True, True))

    def test_the_gap_is_said_with_its_text(self):
        k = self.keeper()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            k._relay_gap({"n": 3, "units": {"web.service": 3}, "stops": 1, "since": 1000.0})
        self.assertIn("durante la sustitución del gate el núcleo frenó 3 intento(s): web.service (3)", out.getvalue())
        ev = k.events[0]
        self.assertEqual((ev["action"], ev["n"], ev["stops"]), ("self_gate_relay", 3, 1))

    def test_nothing_to_say_is_said_too(self):
        k = self.keeper()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            k._relay_gap({"n": 0})
        self.assertIn("no frenó nada", out.getvalue())

    def test_the_guardian_turns_them_into_findings(self):
        got = selfprotect.findings([{"at": 5.0, "action": "self_gate_relay", "n": 2, "units": {"web.service": 2},
                                     "stops": 0}])
        self.assertEqual([(f["sev"], f["kind"]) for f in got], [("high", "self_tamper")])
        self.assertIn("web.service (2)", got[0]["detail"])
        self.assertEqual(selfprotect.findings([{"at": 5.0, "action": "self_gate_relay", "n": 0, "stops": 0}]), [])
        for action in ("self_set_not_arx", "self_handover_refused"):
            got = selfprotect.findings([{"at": 5.0, "action": action, "why": "x", "path": SET, "peer": 9}])
            self.assertEqual([f["sev"] for f in got], ["high"], action)


class AskRelaying(unittest.TestCase):
    """M5: sin gate que conteste, lo de las cuentas llega al relevo (su proceso principal según systemd)."""

    def ask(self, gate_reply, relay_reply, op="authorize", sock=True, absent=True, listening=True):
        asked = []

        def ask_gate(req, timeout=3.0, path=selfprotect.SOCK, limit=8192):
            asked.append(path)
            return gate_reply if path == selfprotect.SOCK else relay_reply
        with mock.patch.object(selfprotect, "ask_gate", ask_gate), \
                mock.patch.object(selfprotect, "gate_absent", lambda: absent), \
                mock.patch.object(selfprotect, "gate_listening", lambda path=selfprotect.SOCK: listening), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: sock and p == selfprotect.RELAY_SOCK):
            return selfprotect.ask_relaying({"op": op}), asked

    def test_the_gate_first(self):
        self.assertEqual(self.ask({"ok": 1}, {"ok": 2}), ({"ok": 1}, [selfprotect.SOCK]))

    def test_the_relay_when_there_is_no_gate_process(self):
        self.assertEqual(self.ask(None, {"ok": 2})[0], {"ok": 2})

    def test_n1_a_gate_that_does_not_answer_sends_nobody_to_the_relay(self):
        """N1: «no contesta» (sus huecos ocupados, una conexión cerrada) no es «no hay gate»."""
        self.assertEqual(self.ask(None, {"ok": 2}, absent=False), (None, [selfprotect.SOCK]))

    def test_r4_nobody_listening_on_the_gate_socket_counts_as_no_gate(self):
        """R4: un gate que arranca y aún no escucha, o que se reinicia en bucle: el relevo (comprobado) atiende."""
        self.assertEqual(self.ask(None, {"ok": 2}, absent=False, listening=False)[0], {"ok": 2})

    def test_n2_the_gate_says_the_relay_answers(self):
        self.assertEqual(self.ask({"ok": False, "why": "relay", "relay": True}, {"ok": 2}, absent=False)[0],
                         {"ok": 2})
        # y si el relevo no pasa la comprobación (ask_gate da None), lo que dijo el gate: nada abierto
        self.assertEqual(self.ask({"ok": False, "why": "relay", "relay": True}, None, absent=False)[0],
                         {"ok": False, "why": "relay", "relay": True})

    def test_only_what_the_accounts_ask(self):
        self.assertEqual(self.ask(None, {"ok": 2}, op="secrets_handover"), (None, [selfprotect.SOCK]))
        self.assertEqual(self.ask(None, {"ok": 2}, sock=False), (None, [selfprotect.SOCK]))

    def test_what_an_account_needs_to_open_the_window_or_give_the_permit(self):
        """Lo que piden `arx protect unlock` y `arx authorize-upgrade --remove` por el camino de las cuentas (lab: sin
        auth_begin, la cuenta no llegaba al relevo)."""
        import re as _re
        from arx import accounts
        with open(accounts.__file__, encoding="utf-8") as f:
            src = f.read()
        flow = src[src.index("def _gate_auth("):src.index("def _store_rehash(")]
        for op in set(_re.findall(r'"op": "([a-z_]+)"', flow)) | {"unlock", "permit", "permit_check", "status"}:
            self.assertIn(op, selfprotect.RELAY_OPS, op)

    def test_the_relay_socket_answers_only_those(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.ops = selfprotect.RELAY_OPS
        k.accts = {"accounts": {}}

        class Conn:
            def __init__(self):
                self.sent = b""
                self.data = [b'{"op": "secrets_handover"}\n']

            def settimeout(self, t):
                pass

            def recv(self, n):
                return self.data.pop(0) if self.data else b""

            def sendall(self, b):
                self.sent += b
        c = Conn()
        with mock.patch.object(selfprotect, "is_service", lambda pid: False):
            k._handle_request(c, 5)
        self.assertEqual(json.loads(c.sent), {"ok": False, "why": "op"})


class RelayFindings(unittest.TestCase):
    """Lo que dice el guardián del relevo (L6: un relevo muerto sale de «who», no del fichero de estado)."""

    def findings(self, state, dead=(), fake=None):
        with mock.patch.object(gaterelay, "read_state", lambda path=gaterelay.STATE:
                               (fake or {}) if path == gaterelay.FAKE_STATE else state), \
                mock.patch.object(selfprotect, "dead_relays", lambda: list(dead)):
            return [(f["sev"], f["fp_key"].split("|")[1]) for f in selfprotect.relay_findings()]

    def test_killed_while_holding_even_without_the_state_file(self):
        self.assertEqual(self.findings({}, dead=[(SET, 5)]), [("crit", "relay_killed")])

    def test_left_without_handing_over(self):
        self.assertEqual(self.findings({"phase": "left", "why": "unlocked", "at": 1}), [("high", "relay_left")])
        self.assertEqual(self.findings({"phase": "left", "why": "remove", "at": 1}), [])
        self.assertEqual(self.findings({"phase": "left", "why": "shutdown", "at": 1}), [],
                         "el final de un apagado: tras un soft-reboot el fichero de /run sigue ahí")

    def test_no_proof_late_unguarded_failed(self):
        self.assertEqual(self.findings({"phase": "holding", "since": 1, "late": True, "unguarded": True,
                                        "alarms": ["proof", "late"]}),
                         [("high", "relay_unguarded"), ("crit", "relay_proof"), ("crit", "relay_late")])
        self.assertEqual(self.findings({"phase": "failed", "why": "x", "at": 1}), [("high", "relay_failed")])
        self.assertEqual(self.findings({"phase": "done"}), [])

    def test_holding_without_beating(self):
        import time as _t
        self.assertEqual(self.findings({"phase": "holding", "since": 1, "beat": _t.time() - 600}),
                         [("high", "relay_stale")])
        self.assertEqual(self.findings({"phase": "holding", "since": 1, "beat": _t.time()}), [])

    def test_a_set_the_kernel_does_not_guard(self):
        self.assertEqual(self.findings({}, fake={"arx-sec-1": {"why": "gives its maps to who is not registered"}}),
                         [("high", "set_not_arx")])

    def test_no_finding_says_how_to_stop_it(self):
        with mock.patch.object(gaterelay, "read_state", lambda path=gaterelay.STATE: {}), \
                mock.patch.object(selfprotect, "dead_relays", lambda: [(SET, 5)]):
            text = json.dumps(selfprotect.relay_findings())
        self.assertNotIn("forced kill", text)

    def test_dead_relays_from_who(self):
        alive, dead = bpflsm.who_key(10, bpflsm.ROLE_RELAY, 1), bpflsm.who_key(11, bpflsm.ROLE_RELAY, 1)
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 9), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: {alive: b"", dead: b""}), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 1) if pid == 10 else None), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            self.assertEqual(selfprotect.dead_relays(), [(SET, 11)])


class TheGateLeavingLast(unittest.TestCase):
    """Sin nadie más de Arx vivo en el conjunto (sin guardián no hay relevo), el gate quita su backend fijado al irse
    en una actualización: nada niega sin nadie que lo apunte."""

    def keeper(self, who):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = mock.Mock(pinned=True, fds={"who": 5})
        k._me = lambda: (100, 10)
        self.who = who
        return k

    def last(self, who, alive):
        k = self.keeper(who)
        with mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: {key: b"" for key in who}), \
                mock.patch.object(selfprotect, "_stat", lambda pid: alive.get(pid)):
            return k.last_out()

    def test_alone(self):
        me = bpflsm.who_key(100, bpflsm.ROLE_GATE, 10)
        self.assertTrue(self.last([me], {100: (1, 10)}))

    def test_with_the_guardian_alive(self):
        me, guard = bpflsm.who_key(100, bpflsm.ROLE_GATE, 10), bpflsm.who_key(200, bpflsm.ROLE_GUARD, 20)
        self.assertFalse(self.last([me, guard], {100: (1, 10), 200: (1, 20)}))

    def test_a_dead_registration_does_not_count(self):
        me, guard = bpflsm.who_key(100, bpflsm.ROLE_GATE, 10), bpflsm.who_key(200, bpflsm.ROLE_GUARD, 20)
        self.assertTrue(self.last([me, guard], {100: (1, 10), 200: (1, 21)}))     # pid reutilizado

    def test_bpf_exit_alone_unpins(self):
        g = gate.Gate.__new__(gate.Gate)
        dropped = []
        g.bpf = mock.Mock()
        g._bpf_drop = lambda: dropped.append(1)
        g.bpf_exit("alone")
        self.assertEqual(dropped, [1])
        g.bpf_exit("package")          # con el relevo: sigue fijado (solo se sueltan los descriptores)
        self.assertEqual(dropped, [1])


class VacateReadsTheMap(unittest.TestCase):
    """Gate y guardián parados a la vez (la ventana de una cuenta): el guardián ya quitó su registro; el gate, al irse,
    mira el mapa y deja el conjunto vacante (con lo que recordaba, quedaba ocupado sin nadie para siempre)."""

    def test_vacant_when_the_map_is_empty_even_if_it_remembered_the_guardian(self):
        k = _Maps()
        gate_e, guard_e = (100, bpflsm.ROLE_GATE, 10), (200, bpflsm.ROLE_GUARD, 20)
        k.update(1, bpflsm.who_key(*gate_e), b"\1\0\0\0")              # el guardián ya se fue
        k.update(2, struct.pack("<I", 0), b"\1\0\0\0")
        sec = bpflsm.SecretGuard(SET, {"who": 1, "occupied": 2}, {}, False)
        sec.who = {gate_e, guard_e}
        with mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(bpflsm, "map_items", k.items):
            self.assertTrue(sec.vacate(gate_e))
        self.assertEqual(k.m[2], {})

    def test_not_vacant_while_someone_is_registered(self):
        k = _Maps()
        gate_e, guard_e = (100, bpflsm.ROLE_GATE, 10), (200, bpflsm.ROLE_GUARD, 20)
        for e in (gate_e, guard_e):
            k.update(1, bpflsm.who_key(*e), b"\1\0\0\0")
        k.update(2, struct.pack("<I", 0), b"\1\0\0\0")
        sec = bpflsm.SecretGuard(SET, {"who": 1, "occupied": 2}, {}, False)
        sec.who = {gate_e, guard_e}
        with mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(bpflsm, "map_items", k.items):
            self.assertFalse(sec.vacate(gate_e))
        self.assertIn(struct.pack("<I", 0), k.m[2])


class PinDue(unittest.TestCase):
    def test_after_a_handover_the_backend_goes_into_the_adopted_set(self):
        g = gate.Gate.__new__(gate.Gate)
        g.keeper = mock.Mock(sec=mock.Mock(pinned=True, path=SET))
        g.bpf = mock.Mock(pinned=None)
        self.assertTrue(g.pin_due())
        g.bpf.pinned = SET
        self.assertFalse(g.pin_due())
        g.bpf = None
        with mock.patch.object(gate.os.path, "exists", lambda p: p == SET + "/g_link"):
            self.assertTrue(g.pin_due())            # lo de un gate anterior: se lee y se quita
        g.keeper = mock.Mock(sec=None)
        self.assertFalse(g.pin_due())


class EverythingLoadedBeforeThePackageChanges(unittest.TestCase):
    """Lo que usa el relevo después de que el paquete cambie el archivo está cargado antes de READY; un import de Arx
    que faltara falla (no lee el archivo nuevo con el índice del viejo)."""

    def tearDown(self):
        sys.meta_path[:] = [f for f in sys.meta_path if not isinstance(f, gaterelay._NoLateImports)]

    @staticmethod
    def preload():
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {}), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: ([], [])), \
                mock.patch.object(gaterelay, "decide", lambda policy: None):
            gaterelay.preload({})

    def test_preload_then_guard(self):
        self.preload()
        gaterelay.guard_imports()
        for name in gaterelay.PRELOAD:
            self.assertIn(name, sys.modules, name)
        with self.assertRaises(ImportError):
            __import__("arx.modules.no_such_module_for_the_relay")

    def test_the_relay_paths_run_with_the_guard_on(self):
        """Lo que hace el relevo en cada repaso (lo negado, el gate nuevo, su comprobación, la decisión de una parada,
        su aviso) no importa nada de Arx que no esté ya cargado."""
        self.preload()
        gaterelay.guard_imports()
        k = _Maps()
        r = gaterelay.Relay([SET], b"k" * 16, {"since": 0.0}, "the package file is not known")
        h = r.holds[0]
        h.who, h.occ, h.hb, h.denied, h.files = 1, 2, 3, 4, 5
        from arx import notify
        with mock.patch.object(bpflsm, "take_denials", lambda fd, by=None, owed=None: [{"cgroup": 1, "n": 1, "ino": 2}]), \
                mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(bpflsm, "map_items", k.items), \
                mock.patch.object(bpflsm, "_elem", lambda *a, **kw: b"\1\0\0\0"), \
                mock.patch.object(gate, "_append_events", lambda items, path=None: None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 5)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: None), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {}), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: ([], [])), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda pid: None), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: True), \
                mock.patch.object(selfprotect, "_exe_argv",
                                  lambda pid: ("/usr/bin/python3", ["python3", "/usr/lib/arx/arx.pyz", "gate", "run"])), \
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: None), \
                mock.patch.object(notify, "send", lambda *a, **kw: None), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(r.drain(), 1)
            self.assertIsNone(r.step(100.0))           # sin con qué comprobar el .pyz: no pasa, y avisa
            self.assertIn("proof", r.alarmed)
            r.leave("shutdown")
        from arx.modules import upgrade_permit
        with mock.patch.object(upgrade_permit, "transaction_packages", lambda strict=False: []), \
                mock.patch.object(gaterelay, "final_shutdown", lambda: False):
            self.assertEqual(gaterelay.decide(mock.Mock(decide=lambda: "package")), "remove")


class TheStateOfTheServer(unittest.TestCase):
    def test_these_tests_do_not_touch_it(self):
        def stamp():
            try:
                return os.stat(gaterelay.STATE).st_mtime_ns
            except OSError:
                return None
        before = stamp()
        gaterelay.write_state({"phase": "left", "why": "x"})
        self.assertEqual((stamp(), gaterelay.read_state().get("why")), (before, "x"))


class ModuleGuardWhileArxCreates(unittest.TestCase):
    """Revisión Z2, el programa del guardián de módulos ejecutado: con la clave (mapa, 0) puesta, ningún mapa se da por
    su id a quien no es Arx (un mapa recién creado tiene id antes de que Arx lo apunte); sin ella, como siempre. Lo
    negado así queda apuntado con el id pedido."""
    OFF = {"arg": {"bpf": 0, "attr": 1}, "group_leader": 16, "start": 24}
    MAPS = {"ids": 3, "procs": 4, "denied": 5, "hold": 6}
    KEYS = {"ids": 8, "procs": 16, "denied": 4, "hold": 4}
    VALS = {"ids": 4, "procs": 4, "denied": 8, "hold": 8}
    ARX, OTHER = 300, 400
    BORN = 5000                                            # el comienzo de los dos, en ticks

    def run_prog(self, pid, mid, cmd=modguard.BPF_MAP_GET_FD_BY_ID, held=False, arx_ids=(), born=BORN, task_btf=True):
        from test_0112_identidad_arx import IdentVM
        tables = {"ids": {struct.pack("<II", modguard.OBJ_MAP, i): b"\1\0\0\0" for i in arx_ids},
                  "procs": {bpflsm.ident_key(self.ARX, self.BORN): b"\1\0\0\0"}}
        if held:
            tables["ids"][struct.pack("<II", modguard.OBJ_MAP, 0)] = b"\1\0\0\0"
        vm = IdentVM({**self.OFF, "tgid": 8}, self.MAPS, self.KEYS, self.VALS, current=0x5000)
        vm.task(0x5000, pid, born * bpflsm.NSEC_PER_TICK + 7)
        vm.tables = tables
        ctx, attr = 0x1000, 0x2000
        vm.put(ctx, 8, cmd)
        vm.put(ctx + 8, 8, attr)
        vm.put(attr, 4, mid)
        code = modguard.bpf_program(self.OFF, self.MAPS["ids"], self.MAPS["procs"], self.MAPS["denied"],
                                    hold_fd=self.MAPS["hold"], task_btf=task_btf)
        got = vm.run(code, ctx) & 0xFFFFFFFF
        return {0: "allow", -bpflsm.EPERM & 0xFFFFFFFF: "deny", -2 & 0xFFFFFFFF: "exit -2"}[got], tables

    def test_as_always_without_the_hold(self):
        self.assertEqual(self.run_prog(self.OTHER, 77)[0], "allow")                  # un mapa que no es de Arx
        self.assertEqual(self.run_prog(self.OTHER, 77, arx_ids=(77,))[0], "exit -2")  # uno de Arx: ENOENT
        self.assertEqual(self.run_prog(self.ARX, 77, arx_ids=(77,))[0], "allow")

    def test_arx_is_its_number_and_its_start(self):
        """Quién es Arx lo dicen los dos (bpflsm.current_ident), se lean como se lean."""
        for task_btf in (True, False):
            for held, ids in ((False, (77,)), (True, ())):
                self.assertEqual(self.run_prog(self.ARX, 77, held=held, arx_ids=ids, task_btf=task_btf)[0], "allow")
                got, tables = self.run_prog(self.ARX, 77, held=held, arx_ids=ids, born=self.BORN + 1, task_btf=task_btf)
                self.assertEqual(got, "deny" if held else "exit -2")
                self.assertIn(struct.pack("<I", self.ARX), tables["hold" if held else "denied"])

    def test_while_arx_creates_no_map_by_id_for_outsiders(self):
        got, tables = self.run_prog(self.OTHER, 78, held=True)
        self.assertEqual(got, "deny")
        self.assertEqual(tables["hold"][struct.pack("<I", self.OTHER)][:4], struct.pack("<I", 78))
        self.assertEqual(self.run_prog(self.ARX, 78, held=True)[0], "allow")

    def test_the_hold_is_only_for_maps(self):
        self.assertEqual(self.run_prog(self.OTHER, 78, cmd=modguard.BPF_PROG_GET_FD_BY_ID, held=True)[0], "allow")

    def test_what_was_denied_counts_only_if_it_was_an_arx_map(self):
        mg = modguard.ModGuard.__new__(modguard.ModGuard)
        mg.hold_fd = 6
        mg.ids = {(modguard.OBJ_MAP, 78)}
        store = {struct.pack("<I", 400): struct.pack("<II", 78, 1), struct.pack("<I", 401): struct.pack("<II", 99, 1)}
        with mock.patch.object(modguard.b, "map_items", lambda fd, ks, vs, limit=0: dict(store)), \
                mock.patch.object(modguard.b, "map_delete", lambda fd, k: store.pop(k, None)):
            got = mg.hold_attempts()
        self.assertEqual([a["pid"] for a in got], [400])
        self.assertEqual(store, {})


class KeeperCreating(unittest.TestCase):
    """Keeper.creating: el guardián de módulos sujeta mientras se crea, apunta los ids nuevos y suelta; anidado, suelta
    al salir del último."""

    def test_hold_protect_release(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        log = []
        k.mg = mock.Mock(hold=lambda: log.append("hold"), release=lambda: log.append("release"),
                         protect_ids=lambda fds, extra=None, shared=(): log.append(("ids", tuple(fds()))), hold_attempts=lambda: [])
        k._arx_fds = lambda: [7]
        with k.creating():
            log.append("create-a")
            with k.creating():
                log.append("create-b")
        self.assertEqual(log, ["hold", "create-a", "create-b", ("ids", (7,)), ("ids", (7,)), "release"])

    def test_without_the_module_guard_it_just_creates(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.mg = None
        with k.creating():
            pass

    def test_the_module_guard_is_born_guarded(self):
        """Uno provisional, nacido con su clave (mapa, 0) y sus procesos congelados (L7), sujeta mientras nacen los
        mapas de sesión y el de verdad; el de verdad apunta sus ids antes de que el provisional se vaya."""
        log = []

        class FakeMG:
            n = 0

            def __init__(self, maps=None, provisional=None, homes=None):
                FakeMG.n += 1
                self.name = "boot" if provisional is not None else "real"
                self.ids = set()
                log.append(("new", self.name, maps, sorted(provisional) if provisional is not None else None))

            def protect(self, procs):
                log.append(("procs", self.name, sorted(procs)))

            def hold(self):
                log.append(("hold", self.name))

            def protect_ids(self, fds, extra=None, shared=()):
                self.ids = {(modguard.OBJ_MAP, 5)}
                log.append(("ids", self.name))

            def hold_attempts(self):
                return []

            def own_fds(self):
                return []

            def close(self):
                log.append(("close", self.name))
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events = []
        k.mg, k.sg, k.bt, k.kc, k.extra_fds = None, None, None, None, None
        k._session_maps = lambda: log.append(("session maps",)) or "MAPS"
        k._sync_lineage = lambda: log.append(("lineage",))
        with mock.patch.object(modguard, "ModGuard", FakeMG), mock.patch.object(selfprotect.os, "getpid", lambda: 7), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 70) if pid == 7 else None):
            k._new_modguard({(1, 10)})
        self.assertEqual(log, [("new", "boot", None, [(1, 10), (7, 70)]), ("lineage",), ("session maps",),
                               ("new", "real", "MAPS", None), ("procs", "real", [(1, 10), (7, 70)]), ("ids", "real"),
                               ("close", "boot")])
        self.assertEqual(k.mg.name, "real")

    def test_the_provisional_one_is_frozen_and_checked(self):
        made, frozen = {}, []

        def create(ks, vs, n, name, kind=1, flags=0):
            fd = 100 + len(made)
            made[fd] = {"name": name, "flags": flags, "items": {}}
            return fd

        def update(fd, k, v):
            made[fd]["items"][k] = v
        tamper = {}
        def items(fd, ks, vs, limit=0):
            return {**made[fd]["items"], **tamper.get(made[fd]["name"], {})}
        with mock.patch.object(modguard.b, "map_create", create), mock.patch.object(modguard.b, "map_update", update), \
                mock.patch.object(modguard.b, "map_freeze", lambda fd: frozen.append(made[fd]["name"])), \
                mock.patch.object(modguard.b, "map_items", items), \
                mock.patch.object(modguard.b, "prog_load", lambda *a, **kw: (900, "")), \
                mock.patch.object(modguard, "load_program", lambda *a, **kw: b""), \
                mock.patch.object(modguard, "bpf_program", lambda *a, **kw: b""), \
                mock.patch.object(modguard.b, "attach", lambda fd: 901), \
                mock.patch.object(modguard, "offsets", lambda btf: {"hooks": {"read": 1, "load": 2, "bpf": 3},
                                                                    "arg": {"bpf": 0, "attr": 1}}), \
                mock.patch.object(modguard.b, "BTF", lambda data: None), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")):
            mg = modguard.ModGuard(provisional={(10, 100), (11, 110)})
            self.assertEqual(sorted(frozen), [b"arx_mod_ids", b"arx_mod_procs"])
            ro = {m["name"]: m["flags"] for m in made.values()}
            self.assertTrue(ro[b"arx_mod_ids"] & bpflsm.BPF_F_RDONLY_PROG and ro[b"arx_mod_procs"] &
                            bpflsm.BPF_F_RDONLY_PROG)
            self.assertEqual(mg.procs, {(10, 100), (11, 110)})
            made.clear()
            frozen.clear()
            tamper[b"arx_mod_procs"] = {bpflsm.ident_key(666, 6): b"\1\0\0\0"}       # alguien se metió antes de congelar
            with self.assertRaises(bpflsm.BpfError):
                modguard.ModGuard(provisional={(10, 100)})

    def test_the_gate_creates_its_backend_under_it(self):
        with open(gate.__file__, encoding="utf-8") as f:
            src = f.read()
        body = src[src.index("    def bpf_sync(self)"):src.index("    def _bpf_drop(self)")]
        self.assertIn("with self._creating():\n                    self.bpf = bpflsm.Enforcer()\n"
                      "                    self._guard_new_backend()", body)
        run = src[src.index("def run_service("):src.index("def _leave_if_final(")]
        self.assertLess(run.index("keeper.sync()"), run.index("g.bpf_sync()"))
        self.assertLess(run.index("keeper.sync()"), run.index("g.brake_sync()"))


# ── revisión gatepin, ronda 6 (rev-gatepin6.md: N1-N6) ──────────────────────────────────────────────────────────
class _FakeRelaySocket:
    """Un proceso cualquiera que escucha donde escucharía el relevo y contesta lo que quiere (lo que apunta, en
    `seen`)."""

    def __init__(self, path):
        import socket
        import threading
        self.seen = []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(8)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                try:
                    data = c.recv(65536)
                except OSError:
                    continue
                if data:
                    self.seen.append(data)
                    with contextlib.suppress(OSError):
                        c.sendall(b'{"ok": true, "unlocked_until": 9e12}\n')

    def close(self):
        self.srv.close()


class N1TheClientChecksTheRelay(unittest.TestCase):
    """N1: el relevo que dice systemd no basta: registrado como relevo en el conjunto que anotó el gate de este arranque
    (con sus ids) y que el núcleo guarda. Y nada sale hacia él antes de comprobarlo."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.sock = os.path.join(self.tmp, "gate-relay.sock")
        self.fake = _FakeRelaySocket(self.sock)
        self.addCleanup(self.fake.close)
        self.rec = {"name": "arx-sec-77", "ids": {"who": 5, "files": 6}, "boot": "b1"}
        for p in (mock.patch.object(selfprotect, "RELAY_SOCK", self.sock),
                  mock.patch.object(selfprotect, "_peer_pid", lambda s: 31337), \
                  mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True),
                  mock.patch.object(selfprotect, "_relay_main", lambda: 31337),
                  mock.patch.object(selfprotect, "_boot_id", lambda: "b1"),
                  mock.patch.object(bpflsm, "pin_root", lambda: "/sys/fs/bpf")):
            p.start()
            self.addCleanup(p.stop)

    def trusted(self, rec=None, ids=None, kernel=None, registered=True, holds=True, guarded=True):
        rec = self.rec if rec is None else rec
        with mock.patch.object(selfprotect, "gate_record", lambda: rec or None), \
                mock.patch.object(selfprotect, "set_ids", lambda path: ids if ids is not None else self.rec["ids"]), \
                mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: self.fail(kernel)), \
                mock.patch.object(selfprotect, "relay_holds_secrets", lambda pid, timeout=3.0: holds), \
                mock.patch.object(selfprotect, "set_fd_guarded", lambda path: guarded), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: registered and path == SET):
            return selfprotect.relay_trusted(31337)

    def test_the_real_relay_in_the_recorded_set(self):
        self.assertTrue(self.trusted())

    def test_without_a_record_of_this_boot(self):
        self.assertFalse(self.trusted(rec={}))

    def test_a_set_made_later_has_other_ids(self):
        self.assertFalse(self.trusted(ids={"who": 900, "files": 901}))

    def test_the_client_asks_the_kernel_nothing_it_would_deny(self):
        """Sin sondas desde el cliente: cada negativa del núcleo cuenta como un intento contra los secretos."""
        self.assertTrue(self.trusted(kernel="se habría sondeado"))

    def test_not_registered_in_the_recorded_set(self):
        self.assertFalse(self.trusted(registered=False))

    def test_not_the_main_process_of_the_relay_unit(self):
        with mock.patch.object(selfprotect, "_relay_main", lambda: 4242):
            self.assertFalse(self.trusted())

    def test_nothing_is_sent_to_an_unchecked_relay(self):
        """El PoC de N1 (d): la clave y el código no salen hacia un relevo que no pasa la comprobación (ni la de antes de
        conectar ni el reto)."""
        for checked, holds in ((None, True), (31337, False), (4242, True)):
            with mock.patch.object(selfprotect, "relay_checked", lambda: checked), \
                    mock.patch.object(selfprotect, "relay_holds_secrets", lambda pid, timeout=3.0: holds):
                got = selfprotect.ask_gate({"op": "authorize", "key": "la clave", "code": "123456"},
                                           path=self.sock, timeout=2.0)
            __import__("time").sleep(0.2)
            self.assertIsNone(got, (checked, holds))
            self.assertEqual(self.fake.seen, [])

    def test_with_the_check_it_is_asked(self):
        with mock.patch.object(selfprotect, "relay_checked", lambda: 31337), \
                mock.patch.object(selfprotect, "relay_holds_secrets", lambda pid, timeout=3.0: True):
            got = selfprotect.ask_gate({"op": "status"}, path=self.sock, timeout=2.0)
        self.assertTrue(got["ok"])

    def test_rev9_what_needs_no_socket_goes_before_connecting(self):
        """rev-gatepin9: la unidad, el programa, «who», el conjunto anotado y la guarda, antes de conectar (systemd
        puede tardar y el relevo atiende con plazo desde que acepta); ya conectado, solo el reto."""
        order = []
        with mock.patch.object(selfprotect, "relay_checked", lambda: (order.append("checked"), 31337)[1]), \
                mock.patch.object(selfprotect, "_peer_pid", lambda s: (order.append("connected"), 31337)[1]), \
                mock.patch.object(selfprotect, "relay_holds_secrets",
                                  lambda pid, timeout=3.0: (order.append("challenge"), True)[1]):
            got = selfprotect.ask_gate({"op": "status"}, path=self.sock, timeout=2.0)
        self.assertTrue(got["ok"])
        self.assertEqual(order, ["checked", "connected", "challenge"])

    def test_without_the_ioctl_and_lock_guard_the_challenge_is_not_asked(self):
        """rev-gatepin7: sin file_ioctl y file_lock en el conjunto, el descriptor del reto daría algo: no se pide."""
        self.assertFalse(self.trusted(guarded=False))

    def test_r2_a_hand_written_record_without_the_challenge_does_not_pass(self):
        """R2: el estado lo pudo escribir quien no es el gate (con su conjunto y su relevo registrado): sin el reto, no."""
        self.assertFalse(self.trusted(holds=False))

    def test_the_record_is_of_this_boot_and_inside_the_sealed_state(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}):
            from arx import accounts, config, tpmseal
            path = config.state_dir() / accounts.GATE_STATE
            config.write_json(path, {"set": self.rec})
            self.assertIsNone(selfprotect.gate_record(), "R2: escrito a mano, fuera del estado sellado")
            with mock.patch.object(tpmseal, "_state_key", lambda name, create=False: (None, "none")):
                config.write_json(path, tpmseal.state_seal(selfprotect.GATE_SEAL, {"set": self.rec}, nv=None))
            self.assertEqual(selfprotect.gate_record(), self.rec, "sin TPM, la foto sellada (cuentasfix4)")
            with mock.patch.object(selfprotect, "_boot_id", lambda: "b2"):
                self.assertIsNone(selfprotect.gate_record())


class N1WhenIsThereNoGate(unittest.TestCase):
    """R1: con la identidad comprobada (_main_pid, por candidatos), no con el MainPID que dice systemd."""

    def absent(self, main=None, cands=(), ambiguous=None):
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: main), \
                mock.patch.object(selfprotect, "_candidates", lambda unit, times=None: list(cands)), \
                mock.patch.dict(selfprotect._ambiguous, ({"arx-gate.service": ambiguous} if ambiguous else {}),
                                clear=True), \
                mock.patch.object(selfprotect, "_systemd_show",
                                  lambda unit, props: self.fail("el MainPID en crudo no decide")):
            return selfprotect.gate_absent()

    def test_the_verified_gate(self):
        self.assertFalse(self.absent(main=77))

    def test_systemd_names_another_process_but_a_gate_candidate_lives(self):
        self.assertFalse(self.absent(main=None, cands=[77]))

    def test_two_candidates_is_doubt_not_absence(self):
        self.assertFalse(self.absent(ambiguous=[77, 78]))

    def test_no_candidate_at_all(self):
        self.assertTrue(self.absent())

    def test_an_error_counts_as_a_gate(self):
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 1 / 0):
            self.assertFalse(selfprotect.gate_absent())

    def test_r4_nobody_listening(self):
        import socket
        import tempfile
        d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        path = os.path.join(d, "gate.sock")
        self.assertFalse(selfprotect.gate_listening(path), "no existe")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        self.assertFalse(selfprotect.gate_listening(path), "existe, nadie escucha: conexión rechazada")
        srv.listen(1)
        self.addCleanup(srv.close)
        self.assertTrue(selfprotect.gate_listening(path))


class R2TheChallenge(unittest.TestCase):
    """R2: el relevo prueba que sujeta los secretos: un descriptor del fichero, abierto ahora desde el conjunto, sin
    acceso (ni leer ni escribir), por SCM_RIGHTS."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.totp = os.path.join(self.tmp, "gate-totp.json")
        with open(self.totp, "w") as f:
            f.write("secreto")
        self.sock = os.path.join(self.tmp, "gate-relay.sock")
        for p in (mock.patch.object(selfprotect, "RELAY_SOCK", self.sock),
                  mock.patch.object(selfprotect, "_totp_path", lambda: self.totp),
                  mock.patch.object(selfprotect, "_peer_pid", lambda s: 5150), \
                  mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True)):
            p.start()
            self.addCleanup(p.stop)

    def serve(self, opener):
        import socket
        import threading
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.sock)
        srv.listen(4)
        self.addCleanup(srv.close)

        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                with c:
                    c.recv(4096)
                    fd = opener()
                    try:
                        if fd is None:
                            c.sendall(b'{"ok": true}\n')
                        else:
                            socket.send_fds(c, [b'{"ok": true}\n'], [fd])
                    except BrokenPipeError:
                        pass   # el cliente puede colgar sin leer la respuesta
                    finally:
                        if fd is not None:
                            os.close(fd)
        threading.Thread(target=loop, daemon=True).start()

    def test_the_keeper_of_the_relay_answers_it_and_the_client_checks_it(self):
        import fcntl
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.ops = selfprotect.RELAY_SERVED
        k.proof_sets = [SET]
        guard = mock.patch.object(selfprotect, "set_fd_guarded", lambda path: True)
        guard.start()
        self.addCleanup(guard.stop)

        class Conn:
            def __init__(self):
                self.fds, self.sent = [], b""

            def sendall(self, b):
                self.sent += b
        c = Conn()
        real_open = os.open
        with mock.patch.object(selfprotect.socket, "send_fds",
                               lambda sock, bufs, fds: sock.fds.extend(os.dup(x) for x in fds)), \
                mock.patch.object(selfprotect.os, "open", lambda path, flags, *a: real_open(
                    path, os.O_RDONLY if flags & os.O_ACCMODE == selfprotect.O_NO_ACCESS else flags, *a)
                    if sys.platform == "darwin" else real_open(path, flags, *a)):
            k._relay_proof(c)
        self.assertEqual(len(c.fds), 1)
        if sys.platform.startswith("linux"):
            self.assertEqual(fcntl.fcntl(c.fds[0], fcntl.F_GETFL) & os.O_ACCMODE, selfprotect.O_NO_ACCESS)
            with self.assertRaises(OSError):
                os.read(c.fds[0], 1)               # no revela nada
        os.close(c.fds[0])

    def test_without_the_fd_guard_the_relay_does_not_hand_it_out(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.ops = selfprotect.RELAY_SERVED
        k.proof_sets = [SET]

        class Conn:
            sent = b""

            def sendall(self, b):
                Conn.sent += b
        with mock.patch.object(selfprotect, "set_fd_guarded", lambda path: False):
            k._relay_proof(Conn())
        self.assertEqual(json.loads(Conn.sent), {"ok": False, "why": "fd guard"})

    def test_the_set_guards_ioctl_and_locks_with_the_open_rule(self):
        """El conjunto lleva file_ioctl y file_lock con el programa de file_open (el primer argumento es el mismo)."""
        progs = {hook: build for hook, _link, build, _name in bpflsm.SEC_PROGRAMS}
        self.assertIs(progs["ioctl"], bpflsm.sec_open_program)
        self.assertIs(progs["lock"], bpflsm.sec_open_program)
        self.assertEqual(bpflsm.SEC_HOOKS["ioctl"], "bpf_lsm_file_ioctl")
        self.assertEqual(bpflsm.SEC_HOOKS["lock"], "bpf_lsm_file_lock")
        self.assertEqual(set(bpflsm.SEC_FD_GUARD) - set(bpflsm.SEC_LINKS), set())

    def test_the_gate_does_not_hand_it_out(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.ops = None

        class Conn:
            sent = b""

            def sendall(self, b):
                Conn.sent += b
        c = Conn()
        k._relay_proof(c)
        self.assertEqual(json.loads(c.sent), {"ok": False, "why": "op"})

    def test_the_real_holder_passes(self):
        import fcntl
        if not sys.platform.startswith("linux"):
            self.skipTest("el modo sin acceso de open(2) es de Linux")
        self.serve(lambda: os.open(self.totp, selfprotect.O_NO_ACCESS))
        self.assertTrue(selfprotect.relay_holds_secrets(5150, timeout=2.0))
        self.assertTrue(fcntl)

    def test_a_readable_descriptor_does_not_pass(self):
        """Un descriptor con el que se pudiera leer revelaría los secretos: no vale como prueba."""
        self.serve(lambda: os.open(self.totp, os.O_RDONLY))
        self.assertFalse(selfprotect.relay_holds_secrets(5150, timeout=2.0))

    def test_another_file_does_not_pass(self):
        other = os.path.join(self.tmp, "otro")
        open(other, "w").close()
        self.serve(lambda: os.open(other, os.O_RDONLY))
        self.assertFalse(selfprotect.relay_holds_secrets(5150, timeout=2.0))

    def test_no_descriptor_does_not_pass(self):
        self.serve(lambda: None)
        self.assertFalse(selfprotect.relay_holds_secrets(5150, timeout=2.0))

    def test_another_process_on_the_socket_does_not_pass(self):
        self.serve(lambda: None)
        self.assertFalse(selfprotect.relay_holds_secrets(4242, timeout=2.0))


class N1TheGuardianTrustsOnlyTheGate(unittest.TestCase):
    """N1 (1): la ventana y los permisos del guardián, del gate que ha seguido; nunca del relevo."""

    def test_stop_policy_asks_the_gate_only(self):
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}}, shutdown=lambda: False, unit="arx.service")
        asked = []
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: asked.append(req["op"]) or None), \
                mock.patch.object(selfprotect, "ask_relaying", lambda *a, **kw: self.fail("asked the relay")), \
                mock.patch.object(selfprotect, "package_transaction", lambda: False):
            self.assertIsNone(pol.decide())
        self.assertEqual(asked, ["status"])

    def test_its_permits_are_asked_to_whom_it_says(self):
        from arx.modules import upgrade_permit as up
        seen = []
        with mock.patch.object(selfprotect, "ask_relaying", lambda *a, **kw: self.fail("asked the relay")):
            up._gate_permit("remove", None, ask=lambda req, **kw: seen.append(req) or None)
        self.assertEqual(seen[0]["op"], "permit_check")

    def test_the_relay_decides_with_its_own_verifier(self):
        r = gaterelay.Relay([SET], b"k" * 16, {})
        self.assertIsNone(r.ask_local({"op": "status"}))
        k = mock.Mock()
        k.state_lock = __import__("threading").RLock()
        k._dispatch = lambda op, req, pid: {"op": op, "pid": pid}
        r.keeper = k
        self.assertEqual(r.ask_local({"op": "status"}), {"op": "status", "pid": os.getpid()})
        self.assertIsNone(r.ask_local({"op": "authorize"}))


class N1ReservedSlots(unittest.TestCase):
    """N1 (4): ocupar los huecos del gate no deja sin respuesta al guardián, al relevo ni al propio gate."""

    def serve(self):
        import socket
        import tempfile
        import threading
        import time
        d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        path = os.path.join(d, "gate.sock")
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.CLIENTS_MAX = 2
        k._server = None
        k._handle = lambda c: (c.recv(4096), c.sendall(b'{"ok": true}\n'))
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(16)
        k._server = srv
        self.addCleanup(srv.close)
        k._slots = threading.BoundedSemaphore(2)
        k._reserve = {who: threading.BoundedSemaphore(k.RESERVED) for who in ("self", "guard", "relay")}
        k.sec = mock.Mock(path=SET)
        threading.Thread(target=k._accept, daemon=True).start()
        idle = []
        for _ in range(2):               # dos conexiones que no piden nada
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(path)
            idle.append(c)
        self.addCleanup(lambda: [c.close() for c in idle])
        end = time.monotonic() + 10      # sin plazo fijo: hasta que el gate dio los dos huecos a las ociosas
        while k._slots._value and time.monotonic() < end:
            time.sleep(0.01)
        self.assertEqual(k._slots._value, 0, "las dos conexiones ociosas tienen los huecos")
        return path

    def ask(self, path):
        """La respuesta, o b"" si no la hay. Con los huecos llenos, el gate cierra la conexión de quien no tiene hueco
        propio en cuanto la acepta: según llegue ese cierre, falla el envío (EPIPE) o la lectura devuelve vacío."""
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(2.0)
            c.connect(path)
            try:
                c.sendall(b'{"op": "status"}\n')
                return c.recv(4096)
            except OSError:
                return b""

    def test_the_guardian_still_gets_an_answer(self):
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 4321), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 4321), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: False):
            path = self.serve()
            self.assertIn(b"ok", self.ask(path))

    def test_r5_the_relay_slots_do_not_take_the_guardians(self):
        """R5: los huecos van por identidad; al relevo se le reconoce por relay_sender en el conjunto del gate."""
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = mock.Mock(path=SET)

        class C:
            pass
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 5150), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 4321), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: pid == 5150 and path == SET):
            self.assertEqual(k._priority_peer(C()), "relay")
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 6000), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 4321), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: False):
            self.assertIsNone(k._priority_peer(C()), "el principal de la unidad del relevo no basta")
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: os.getpid()):
            self.assertEqual(k._priority_peer(C()), "self")

    def test_anyone_else_gets_no_answer(self):
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 9999), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 4321), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: False):
            path = self.serve()
            self.assertEqual(self.ask(path), b"")


class N2TheRejectedGateSendsAccountsToTheRelay(unittest.TestCase):
    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.state_lock = __import__("threading").RLock()
        k.auth = {}
        k.events = []
        k.sec = None
        k.totp_wait = True
        k.accts = {"accounts": {"mperez": {}}}
        return k

    def request(self, k, op, pid=5):
        class Conn:
            def __init__(self):
                self.sent = b""
                self.data = [json.dumps({"op": op}).encode() + b"\n"]

            def settimeout(self, t):
                pass

            def recv(self, n):
                return self.data.pop(0) if self.data else b""

            def sendall(self, b):
                self.sent += b
        c = Conn()
        with mock.patch.object(selfprotect, "is_service", lambda pid: False):
            k._handle_request(c, pid)
        return json.loads(c.sent)

    def test_told_by_the_relay_it_sends_them_there(self):
        k = self.keeper()
        with mock.patch.object(selfprotect, "relay_sender", lambda pid, path: pid == 5150), \
                mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None), \
                mock.patch.object(selfprotect, "_relay_main", lambda: 5150):
            with contextlib.suppress(AttributeError):   # otro proceso: como cualquier orden que no es suya
                k._dispatch("relay_rejected", {"op": "relay_rejected", "path": SET, "why": "no proof"}, 4444)
            self.assertIsNone(getattr(k, "relay_says", None))
            self.assertEqual(k._dispatch("relay_rejected", {"path": SET, "why": "no proof"}, 5150), {"ok": True})
            for op in ("authorize", "auth_begin", "unlock", "permit", "permit_check", "code"):
                self.assertEqual(self.request(k, op), {"ok": False, "why": "relay", "relay": True}, op)
        with mock.patch.object(selfprotect, "_relay_main", lambda: None):
            self.assertFalse(k._relay_redirect(), "el relevo se fue: el gate vuelve a atender")

    def test_r6_only_from_the_relay_of_the_recorded_set(self):
        k = self.keeper()
        k.auth = {}
        with mock.patch.object(selfprotect, "relay_sender", lambda pid, path: True), \
                mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: "not the recorded set"), \
                mock.patch.object(selfprotect, "_relay_main", lambda: 5150), \
                contextlib.suppress(AttributeError):
            k._dispatch("relay_rejected", {"path": SET, "why": "no proof"}, 5150)
        self.assertIsNone(getattr(k, "relay_says", None))

    def test_with_its_set_it_answers_again(self):
        k = self.keeper()
        k.relay_says = {"pid": 5150, "why": "x"}
        with mock.patch.object(selfprotect, "_relay_main", lambda: 5150):
            self.assertTrue(k._relay_redirect())
            k.sec, k.totp_wait = mock.Mock(path=SET), False
            self.assertFalse(k._relay_redirect())

    def test_the_relay_tells_the_gate_once(self):
        r = gaterelay.Relay([SET], b"k" * 16, {})
        sent = []
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: sent.append(req) or {"ok": True}):
            r.tell_gate(777, 88, "no proof: x")
            r.tell_gate(777, 88, "no proof: x")
        self.assertEqual([(x["op"], x["path"], x["why"]) for x in sent], [("relay_rejected", SET, "no proof: x")])


class N3TheRelayWatch(unittest.TestCase):
    """N3: latir y decidir el apagado en un hilo aparte; un vigía que lo saca en orden si el bucle no avanza."""

    def relay(self):
        r = mock.Mock()
        r.calls = []
        r.beat = lambda: r.calls.append("beat")
        r.observe_pyz = lambda: None
        r.leave = lambda why: r.calls.append(("leave", why))
        r.stalled = lambda secs: r.calls.append("stalled")
        return r

    def run_watch(self, r, progress, down=False, stall=60.0):
        import threading
        import time
        exited = []
        done = threading.Event()

        def exit_fn(code):
            exited.append(code)
            done.set()
        with mock.patch.object(gaterelay, "final_shutdown", lambda: down):
            stop = gaterelay.start_watch(r, progress, threading.Lock(), poll=0.02, stall=stall, exit_fn=exit_fn)
            done.wait(2.0)
            stop.set()
            time.sleep(0.05)
        return exited

    def test_the_end_of_a_shutdown_without_waiting_for_the_main_loop(self):
        import time
        r = self.relay()
        self.assertEqual(self.run_watch(r, [time.monotonic() - 1000.0], down=True), [0])
        self.assertIn(("leave", "shutdown"), r.calls)
        self.assertIn("beat", r.calls)

    def test_a_main_loop_that_does_not_advance(self):
        import time
        r = self.relay()
        self.assertEqual(self.run_watch(r, [time.monotonic() - 100.0], stall=50.0), [3])
        self.assertIn("stalled", r.calls)
        self.assertNotIn(("leave", "shutdown"), r.calls)

    def test_while_it_advances_it_only_beats(self):
        import time
        r = self.relay()
        self.assertEqual(self.run_watch(r, [time.monotonic() + 1e6], stall=50.0), [])
        self.assertIn("beat", r.calls)

    def test_an_alarm_does_not_hold_the_watched_loop(self):
        """Observación de N3: con la red caída la notificación tarda minutos; el bucle vigilado no la espera."""
        import threading
        import time
        r = gaterelay.Relay([SET], b"k" * 16, {})
        gate_ = threading.Event()
        r._notify = lambda text: gate_.wait(5.0)
        t0 = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            r.alarm("proof", "🔴 aviso")
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertEqual(r.state["alarms"], ["proof"])
        gate_.set()

    def test_leaving_in_order_keeps_the_secrets_guarded(self):
        k = _Maps()
        key = bpflsm.who_key(5150, bpflsm.ROLE_RELAY, 3)
        k.update(41, key, b"\1\0\0\0")
        r = gaterelay.Relay([SET], key, {"since": 1.0}, ("sha256", "ab"))
        h = r.holds[0]
        h.who, h.occ, h.hb, h.files = 41, 42, 43, 45
        h.cg_keys = [b"c" * 16]
        k.update(45, b"c" * 16, b"\1\0\0\0")
        with mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(gaterelay, "write_state", lambda st, path=None: None), \
                mock.patch.object(gaterelay.os, "write", lambda fd, b: len(b)), \
                mock.patch.object(gaterelay.os, "set_blocking", lambda fd, v: None):
            r.stalled(130.0)
        self.assertEqual(struct.unpack("<Q", k.m[43][struct.pack("<I", 0)])[0], bpflsm.BEAT_RELEASED)
        self.assertEqual(list(k.m[41]), [key], "sigue en «who»: el conjunto sigue guardando los secretos")
        self.assertEqual(k.m[45], {}, "sus ficheros de cgroup, fuera")
        self.assertEqual(r.state["phase"], "stalled")

    def test_the_guardian_says_it_once_in_critical(self):
        with mock.patch.object(gaterelay, "read_state", lambda path=gaterelay.STATE:
                               {"phase": "stalled", "why": "stalled 130 s", "pid": 5150, "since": 1.0}
                               if path == gaterelay.STATE else {}), \
                mock.patch.object(selfprotect, "dead_relays", lambda: [(SET, 5150)]):
            got = selfprotect.relay_findings()
        self.assertEqual([(f["sev"], f["fp_key"].split("|")[1]) for f in got], [("crit", "relay_stalled")])

    def test_a_fifo_in_place_of_the_log_does_not_hang_who_writes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "gate_events.jsonl")
            os.mkfifo(path)
            gate._write_events([{"a": 1}], path)       # sin lector: antes se quedaba esperando
            self.assertTrue(__import__("stat").S_ISFIFO(os.stat(path).st_mode))


class N4OneReadOfThePackage(unittest.TestCase):
    def setUp(self):
        import tempfile
        from arx.modules import upgrade_permit
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.addCleanup(upgrade_permit.forget_snapshots)

    def test_r7_a_copy_leaves_nothing_behind(self):
        from arx.modules import upgrade_permit as up
        path = os.path.join(self.tmp, "arx_0.1.2_all.deb")
        with open(path, "wb") as f:
            f.write(b"x")
        snap = up.snapshot(path)
        where, memfd = snap.path, snap.fd is not None
        up.forget_snapshots()
        if not memfd:
            self.assertFalse(os.path.exists(os.path.dirname(where)), "la copia aparte, borrada con su directorio")
        self.assertIsNone(snap.fd)
        self.assertIsNone(up.snap_of(where))

    def test_the_copy_does_not_change_with_the_file(self):
        from arx.modules import upgrade_permit as up
        path = os.path.join(self.tmp, "arx_0.1.2_all.deb")
        with open(path, "wb") as f:
            f.write(b"firmado")
        snap = up.snapshot(path)
        with open(path + ".new", "wb") as f:
            f.write(b"otro")
        os.replace(path + ".new", path)
        with open(snap.path, "rb") as f:
            self.assertEqual(f.read(), b"firmado")
        self.assertEqual(up.pkg_kind(snap.path), "deb")
        self.assertIsNot(up.snapshot(path), snap)
        self.assertEqual(snap.sha256, __import__("hashlib").sha256(b"firmado").hexdigest())

    def test_not_a_regular_file(self):
        from arx.modules import upgrade_permit as up
        path = os.path.join(self.tmp, "arx_0.1.2_all.deb")
        os.mkfifo(path)
        self.assertIsNone(up.snapshot(path))

    def test_only_real_package_managers_by_inode(self):
        from arx.modules import upgrade_permit as up
        proc = os.path.join(self.tmp, "proc")
        os.makedirs(os.path.join(proc, "42", "fd"))
        from test_0112_lim_confianza_manifiestos import make_deb
        deb = os.path.join(self.tmp, "arx_9.9.9_all.deb")
        with open(deb, "wb") as f:                           # un paquete que por dentro es arx
            f.write(make_deb("arx", "9.9.9", "all", {}))
        with open(os.path.join(proc, "42", "cmdline"), "wb") as f:
            f.write(b"\0".join([b"/tmp/dpkg", b"--unpack", deb.encode()]) + b"\0")
        fake_dpkg = os.path.join(self.tmp, "dpkg")
        open(fake_dpkg, "wb").close()
        os.symlink(fake_dpkg, os.path.join(proc, "42", "exe"))

        def run(cmd, **kw):
            import subprocess
            return subprocess.CompletedProcess(cmd, 0, stdout="9.9.9\n", stderr="")
        self.assertEqual(up.transaction_targets(proc, run=run), [], "se llama dpkg, pero no es el dpkg del sistema")
        st = os.stat(fake_dpkg)
        with mock.patch.object(up, "_manager_idents", lambda: {(st.st_dev, st.st_ino)}):
            got = up.transaction_packages(proc, run=run)
        self.assertEqual(got[0][1], "9.9.9")
        self.assertIsNotNone(up.snap_of(got[0][0]), "la ruta es la de la copia de una sola lectura")

    def test_a_python_manager_by_its_script(self):
        from arx.modules import upgrade_permit as up
        proc = os.path.join(self.tmp, "proc")
        os.makedirs(os.path.join(proc, "7"))
        script = os.path.join(self.tmp, "dnf")
        open(script, "wb").close()
        os.symlink(sys.executable, os.path.join(proc, "7", "exe"))
        st = os.stat(script)
        if not os.path.basename(os.path.realpath(sys.executable)).startswith("python"):
            self.skipTest("intérprete sin nombre python")
        self.assertTrue(up._real_manager(proc, "7", ["python3", script, "upgrade"], {(st.st_dev, st.st_ino)}))
        self.assertFalse(up._real_manager(proc, "7", ["python3", "/tmp/otro/dnf", "upgrade"],
                                          {(st.st_dev, st.st_ino)}))

    def test_relsig_reads_the_kind_of_the_copy(self):
        from arx import relsig
        from arx.modules import upgrade_permit as up
        path = os.path.join(self.tmp, "arx_0.1.2_all.deb")
        with open(path, "wb") as f:
            f.write(b"x")
        snap = up.snapshot(path)
        self.assertEqual(relsig._kind(snap.path), "deb")


class N5OnlyTheRecordedSetFromTheRelay(unittest.TestCase):
    def keeper(self, rec=None, seal="ok"):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events = []
        k.sec = None
        k.auth = {"set": rec} if rec else {}
        k.auth_seal = seal
        return k

    def probe(self, k, relay=True, ids=None):
        rec_ids = {"who": 5, "files": 6}
        with mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: None), \
                mock.patch.object(selfprotect, "set_ids", lambda path: ids or rec_ids), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            return k._probe_set({"path": SET, "contract": selfprotect.RELAY_CONTRACT}, relay=relay)

    def test_the_recorded_set_passes(self):
        k = self.keeper({"name": "arx-sec-77", "ids": {"who": 5, "files": 6}, "boot": "b1"})
        self.assertTrue(self.probe(k)["ok"])

    def test_the_first_set_of_a_boot_only_from_the_guardian(self):
        self.assertEqual(self.probe(self.keeper())["why"], "no record of this boot")
        self.assertTrue(self.probe(self.keeper(), relay=False)["ok"])

    def test_a_set_made_with_arx_code_has_other_ids(self):
        k = self.keeper({"name": "arx-sec-77", "ids": {"who": 5, "files": 6}, "boot": "b1"})
        got = self.probe(k, ids={"who": 50, "files": 60})
        self.assertEqual(got["why"], "not the recorded set")
        self.assertEqual(k.events[0]["action"], "self_handover_refused")

    def test_another_boot_or_a_state_that_cannot_be_checked(self):
        rec = {"name": "arx-sec-77", "ids": {"who": 5, "files": 6}, "boot": "b0"}
        self.assertEqual(self.probe(self.keeper(rec))["why"], "no record of this boot")
        rec["boot"] = "b1"
        self.assertEqual(self.probe(self.keeper(rec, seal="forged"))["why"], "no record of this boot")

    def test_the_gate_records_its_set(self):
        k = self.keeper()
        k.sec = mock.Mock(path=SET, pinned=True)
        saved, disk = [], {}
        k._persist_auth = lambda now=False: saved.append(dict(k.auth["set"])) or disk.update(rec=dict(k.auth["set"]))
        with mock.patch.object(selfprotect, "set_ids", lambda path: {"who": 5}), \
                mock.patch.object(selfprotect, "gate_record", lambda: disk.get("rec")), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            k._record_set()
            k._record_set()
        self.assertEqual(saved, [{"name": "arx-sec-77", "ids": {"who": 5}, "boot": "b1"}])

    def test_what_did_not_reach_the_disk_is_tried_again_and_not_at_every_pass(self):
        k = self.keeper()
        k.sec = mock.Mock(path=SET, pinned=True)
        saved, disk, clock = [], {}, [1000.0]
        k._persist_auth = lambda now=False: saved.append(1)
        with mock.patch.object(selfprotect, "set_ids", lambda path: {"who": 5}), \
                mock.patch.object(selfprotect, "gate_record", lambda: disk.get("rec")), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            k._record_set()
            self.assertEqual(len(saved), 1, "anotado en memoria; el disco no lo tiene")
            k._record_set()
            self.assertEqual(len(saved), 2, "otra vez, en la vuelta siguiente")
            k._record_set()
            self.assertEqual(len(saved), 2, "y no en cada vuelta: espera RECORD_RETRY_S")
            clock[0] += selfprotect.RECORD_RETRY_S + 1
            disk["rec"] = {"name": "arx-sec-77", "ids": {"who": 5}, "boot": "b1"}
            k._record_set()
            self.assertEqual(len(saved), 2, "ya en el disco: nada más")
            k._record_set()
        self.assertEqual(len(saved), 2)


class ProbesAreNotAttempts(unittest.TestCase):
    """Las sondas del propio gate y las del guardián antes de irse (que trae el relevo autenticado) no son intentos
    contra los secretos: sin crítico falso tras una actualización."""

    def attempts(self, probe_ok=(), guard=None):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events = []
        k._probe_ok = set(probe_ok)
        k.sec = mock.Mock()
        k.sec.attempts = lambda: [
            {"sender": os.getpid(), "n": 1, "sig": bpflsm.MAPW_MARK, "target": 0, "uid": 0, "comm": "python3"},
            {"sender": 777, "n": 1, "sig": bpflsm.MAPW_MARK, "target": 0, "uid": 0, "comm": "python3"},
            {"sender": 888, "n": 2, "sig": bpflsm.SECRET_MARK, "target": 0, "uid": 0, "comm": "cat"}]
        return k

    def poll(self, k):
        k.sg = k.mg = k.kc = None
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None), \
                mock.patch.object(selfprotect, "_exe", lambda pid: None), \
                mock.patch.object(selfprotect, "_comm", lambda pid: None):
            return [(e["sender"], e["n"]) for e in k.poll() if e["action"] == "self_denied"]

    def test_own_and_announced_probes_are_skipped(self):
        k = self.attempts(probe_ok={777})
        self.assertEqual(self.poll(k), [(888, 2)], "lo de otro proceso sigue siendo un intento")
        self.assertEqual(k._probe_ok, set(), "R3: la lista se vacía")

    def test_checking_who_speaks_before_being_registered_is_the_gates_own(self):
        k = self.attempts()
        k.sec.attempts = lambda: [
            {"sender": pid, "n": 1, "sig": bpflsm.PTRACE_MARK, "target": 4641, "uid": 0, "comm": "python3"}
            for pid in (os.getpid(), 888)]
        self.assertEqual(self.poll(k), [(888, 1)], "lo de otro proceso se dice como siempre")

    def test_r3_one_denial_per_probe_and_only_the_first_time(self):
        k = self.attempts(probe_ok={777})
        k.sec.attempts = lambda: [{"sender": 777, "n": 51, "sig": bpflsm.MAPW_MARK, "target": 0, "uid": 0,
                                   "comm": "python3"}]
        self.assertEqual(self.poll(k), [(777, 50)], "se descuenta la sonda; lo demás de ese pid, se dice")
        self.assertEqual(self.poll(k), [(777, 51)], "la segunda vez ya no se descuenta nada")

    def test_the_guardian_remembers_its_probe_children(self):
        import subprocess
        with mock.patch.object(selfprotect, "_set_name_ok", lambda p: True), \
                mock.patch.object(selfprotect.os, "stat", lambda p: mock.Mock(st_ino=1)), \
                mock.patch.object(selfprotect, "_probe_cache", selfprotect.memo.Memo(ttl=60.0)), \
                mock.patch.object(selfprotect, "_probe_pids", []), \
                mock.patch.object(selfprotect, "_guarded_idents", lambda: []), \
                mock.patch.object(selfprotect.runcmd, "run", lambda *a, **kw: subprocess.CompletedProcess(
                    a[0], 1, stdout=b"4242\n", stderr=b"")):
            selfprotect.probe_outsider(SET)
            self.assertEqual(selfprotect._probe_pids, [4242])

    def test_the_relay_hands_them_over(self):
        r = gaterelay.Relay([SET], b"k" * 16, {})
        r.probes = [4242]
        seen = {}
        with mock.patch.object(selfprotect, "hand_set", lambda path, who, pid, extra=None: seen.update(extra or {})
                               or {"ok": False, "why": "x"}), \
                mock.patch.object(gaterelay, "write_state", lambda st, path=None: None), \
                mock.patch.object(gaterelay.Relay, "primary", lambda self: self.holds[0]), \
                mock.patch.object(gaterelay.Relay, "drain", lambda self: 0):
            r.handover(777)
        self.assertEqual(seen["probes"], [4242])


class Lab14InodeGenerationAndOrphans(unittest.TestCase):
    """lab14: el conjunto guarda su fichero con la generación del inodo (un inodo reutilizado no es él); un conjunto
    huérfano (nadie vivo, otro fichero de secretos) no se espera; el relevo que se va por «remove» lo descarta."""

    def test_the_key_carries_the_generation(self):
        self.assertEqual(bpflsm.file_key(8, 77, 5), struct.pack("<QII", 77, 8, 5))
        self.assertEqual(bpflsm.file_key(8, 77), struct.pack("<QII", 77, 8, 0))

    def test_listed_with_any_generation(self):
        k = _Maps()
        k.update(9, bpflsm.file_key(8, 77, 5), b"\1\0\0\0")
        with mock.patch.object(bpflsm, "map_items", k.items):
            self.assertTrue(bpflsm.file_listed(9, 8, 77))
            self.assertFalse(bpflsm.file_listed(9, 8, 78))

    def test_the_program_looks_with_the_generation_then_without(self):
        off = {"group_leader": 1, "start": 2, "map_id": 9, "i_ino": 64, "i_sb": 40, "s_dev": 16, "d_inode": 48,
               "tgid": 24, "f_inode": 32, "i_generation": 72}
        m = {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8}
        code = bpflsm.sec_open_program(off, m)
        calls = sum(1 for i in range(len(code) // 8) if code[8 * i] == 0x85 and
                    struct.unpack_from("<i", code, 8 * i + 4)[0] == bpflsm.HELPER_MAP_LOOKUP)
        self.assertGreaterEqual(calls, 2, "una con la generación y otra sin ella (cgroupfs)")
        loads = [struct.unpack_from("<h", code, 8 * i + 2)[0] for i in range(len(code) // 8) if code[8 * i] == 0x61]
        self.assertIn(72, loads, "lee inode->i_generation")

    def test_who_is_counted(self):
        """Solo abren el gate y el relevo. Lo negado se cuenta, menos lo del guardián registrado: por su registro (pid,
        papel y comienzo), no por su pid."""
        off = {"group_leader": 8, "start": 16, "i_ino": 64, "i_sb": 40, "s_dev": 16, "f_inode": 32, "i_generation": 72}
        m = {"who": 3, "files": 4, "tries": 8}
        code, tick = bpflsm.sec_open_program(off, m), bpflsm.NSEC_PER_TICK
        for role, pid, start, inode, want in (
                (bpflsm.ROLE_GATE, 70, 500, 77, ("allow", 0)), (bpflsm.ROLE_RELAY, 70, 500, 77, ("allow", 0)),
                (bpflsm.ROLE_GUARD, 70, 500, 77, ("deny", 0)), (bpflsm.ROLE_GUARD, 70, 501, 77, ("deny", 1)),
                (bpflsm.ROLE_GUARD, 71, 500, 77, ("deny", 1)), (bpflsm.ROLE_GUARD, 71, 500, 78, ("allow", 0))):
            tables = {"who": {bpflsm.who_key(70, role, 500): bytes(4)}, "files": {bpflsm.file_key(8, 77, 5): bytes(4)},
                      "tries": {}}
            vm = ByteVM(m, tables, {"who": 16, "files": 16, "tries": 8}, pid, task=(0x5000,))
            for at, size, value in ((0x1000, 8, 0x2000), (0x2000 + 32, 8, 0x3000), (0x3000 + 64, 8, inode),
                                    (0x3000 + 40, 8, 0x4000), (0x4000 + 16, 4, 8), (0x3000 + 72, 4, 5),
                                    (0x5000 + 8, 8, 0x5000), (0x5000 + 16, 8, start * tick)):
                vm.put(at, size, value)
            self.assertEqual((vm.run(code, 0x1000), len(tables["tries"])), want, (role, pid, start, inode))

    def test_set_files_with_generation(self):
        k = _Maps()
        g = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        g.files, g.fds = set(), {"files": 4}
        with mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete):
            g.set_files({(8, 77, 5), (9, 1)})
            self.assertEqual(set(k.m[4]), {bpflsm.file_key(8, 77, 5), bpflsm.file_key(9, 1, 0)})
            self.assertTrue(g.lists(8, 77))
            g.set_files({(8, 78, 6)})
            self.assertEqual(set(k.m[4]), {bpflsm.file_key(8, 78, 6)})

    def orphan(self, alive=False, listed=False, totp=(8, 77)):
        k = _Maps()
        k.update(3, bpflsm.who_key(4242, bpflsm.ROLE_GATE, 9), b"\1\0\0\0")
        if listed:
            k.update(4, bpflsm.file_key(8, 77, 1), b"\1\0\0\0")
        fds = {"who": 3, "files": 4}
        with mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: fds[os.path.basename(path)]), \
                mock.patch.object(bpflsm, "map_items", k.items), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 9) if alive else None), \
                mock.patch.object(selfprotect, "_totp_ident", lambda: totp):
            return selfprotect._set_orphan(SET)

    def test_orphans(self):
        self.assertEqual(self.orphan(), "unlisted", "nadie vivo y un fichero que no lista: se espera y se dice (G3)")
        self.assertEqual(self.orphan(totp=None), "orphan", "sin fichero de secretos: huérfano")
        self.assertIsNone(self.orphan(alive=True), "alguien vivo lo sujeta")
        self.assertIsNone(self.orphan(listed=True), "guarda el fichero de ahora: se espera el paso (o la recuperación)")

    def test_the_relay_leaving_for_remove_discards_its_set(self):
        k = _Maps()
        key = bpflsm.who_key(5150, bpflsm.ROLE_RELAY, 3)
        k.update(41, key, b"\1\0\0\0")
        k.update(42, struct.pack("<I", 0), b"\1\0\0\0")
        r = gaterelay.Relay([SET], key, {"since": 1.0})
        h = r.holds[0]
        h.who, h.occ, h.hb, h.files = 41, 42, 43, 45
        gone = []
        with mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(bpflsm, "map_items", k.items), \
                mock.patch.object(bpflsm, "discard_set", lambda path: gone.append(path)), \
                mock.patch.object(gaterelay, "write_state", lambda st, path=None: None), \
                mock.patch.object(gaterelay.Relay, "drain", lambda self: 0):
            r.leave("remove")
        self.assertEqual(gone, [SET])


class RevGatepin8(unittest.TestCase):
    """rev-gatepin8: G1 (esquema del conjunto y programas nuevos al heredarlo), G3 (huérfano solo sin fichero), G4, y
    lo que dejaban pasar las mutaciones (m3, m7, m9, m15, m17, m18, m19)."""

    # ── G1 ──
    def adopted(self, occ_value):
        k = _Maps()
        k.update(7, struct.pack("<I", 0), struct.pack("<I", occ_value))
        g = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        g.path, g.files, g.fds = SET, set(), {"files": 4, "occupied": 7, "who": 3, "ids": 6}
        g.ids, g.who = {}, set()
        with mock.patch.object(bpflsm, "_elem", lambda cmd, fd, key, value=None, flags=0: k.m.get(fd, {}).get(key)):
            val = bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, 7, struct.pack("<I", 0), bytes(4))
        g.schema = struct.unpack("<I", val)[0] if val else 1
        return g, k

    def test_create_marks_the_schema(self):
        import inspect
        self.assertIn("struct.pack(\"<I\", SET_SCHEMA)", inspect.getsource(bpflsm.SecretGuard.create))
        self.assertIn("g.schema = struct.unpack", inspect.getsource(bpflsm.SecretGuard.adopt))

    def test_an_old_set_gets_keys_without_generation(self):
        g, k = self.adopted(1)
        with mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete):
            g.set_files({(8, 77, 5)})
        self.assertEqual(set(k.m[4]), {bpflsm.file_key(8, 77, 0)}, "lo que busca su programa viejo")

    def test_upgrading_puts_the_new_programs_over_and_then_the_generation(self):
        g, k = self.adopted(1)
        g.files = {(8, 77, 0)}
        k.update(4, bpflsm.file_key(8, 77, 0), b"\1\0\0\0")
        pinned, order, made = [], [], []
        with mock.patch.object(bpflsm, "map_update", lambda fd, key, val: (order.append(("upd", fd)), k.update(fd, key, val))), \
                mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: {h: 1 for h in bpflsm.SEC_HOOKS}), \
                mock.patch.object(bpflsm, "prog_load", lambda insns, btf_id, name, **kw: (100, "")), \
                mock.patch.object(bpflsm, "attach", lambda pfd: (order.append("attach"), 200)[1]), \
                mock.patch.object(bpflsm, "obj_pin", lambda fd, path: pinned.append(path)), \
                mock.patch.object(bpflsm.os, "unlink", lambda p: None), \
                mock.patch.object(bpflsm.os, "replace", lambda a, b: (order.append(("replace", os.path.basename(b))))), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **kw: 60 + len(made)), \
                mock.patch.object(bpflsm, "map_info", lambda fd: made.append(fd) or {"id": 900 + fd}), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: {}), \
                mock.patch.object(bpflsm, "SEC_PROGRAMS", [(h, l, (lambda off, m: b""), b"x")
                                                           for h, l, _b, _n in bpflsm.SEC_PROGRAMS
                                                           if h != keepguard.LAZY]):     # ese, con la primera raíz de btrfs
            g.files = {(8, 77, 0)}
            self.assertTrue(g.upgrade_programs())
        # pinroot y sysctl: un conjunto de antes recibe los mapas de los esquemas que le faltan (sus ids en «ids» antes
        # de fijarlos, con IDS_ANY_FD para `gone`) antes de los programas
        bare = [os.path.basename(p)[:-len(bpflsm.MEND_SUFFIX)] if p.endswith(bpflsm.MEND_SUFFIX) else os.path.basename(p)
                for p in pinned]
        names = sorted(n for n in bare if n in ("lead", "gone", "knobs", "judged"))
        self.assertEqual(names, ["gone", "judged", "knobs", "lead"])
        self.assertEqual(struct.unpack("<I", k.m[6][struct.pack("<I", g.ids["gone"])])[0], bpflsm.IDS_ANY_FD)
        self.assertEqual(struct.unpack("<I", k.m[6][struct.pack("<I", g.ids["lead"])])[0], 1)
        self.assertLess(order.index(("upd", 6)), order.index("attach"))
        self.assertEqual(g.schema, bpflsm.SET_SCHEMA)
        self.assertEqual(struct.unpack("<I", k.m[7][struct.pack("<I", 0)])[0], bpflsm.SET_SCHEMA)
        # los enlaces: los mapas nuevos también se fijan con un nombre temporal y un renombrado (replace_pin), antes
        first_replace = next(i for i, o in enumerate(order) if isinstance(o, tuple) and o[0] == "replace" and
                             o[1].startswith("l_"))
        self.assertTrue(all(o == "attach" for o in order[:first_replace]
                            if not (isinstance(o, tuple) and (o[0] == "upd" or not o[1].startswith("l_")))),
                        "todos enganchados antes de sustituir")   # (los mapas nuevos van antes: pinroot y sysctl)
        # n4 (rev-gatepin9): los nueve, no uno: ningún enlace se sustituye hasta que todos los nuevos están enganchados
        links = [link for h, link, _b, _n in bpflsm.SEC_PROGRAMS if h != keepguard.LAZY]
        self.assertEqual(order[:first_replace].count("attach"), len(links))
        replaced = [o[1] for o in order if isinstance(o, tuple) and o[0] == "replace" and o[1].startswith("l_")]
        self.assertEqual(sorted(replaced), sorted(links))
        self.assertTrue(all("." not in os.path.basename(p) for p in pinned), "H0: bpffs niega los nombres con punto")
        # el esquema sube después de la última sustitución
        i_schema = max(i for i, o in enumerate(order) if o == ("upd", 7))
        self.assertGreater(i_schema, max(i for i, o in enumerate(order) if isinstance(o, tuple) and o[0] == "replace"))

    def test_the_gate_upgrades_an_inherited_set_once_registered(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = mock.Mock(schema=1, path=SET)
        k.totp_inode, k.totp_wait = None, False
        k._me = lambda: (1, 2)
        k._registered = lambda: True
        k._sight_check = lambda: None      # lo que haya en /sys/fs/bpf donde corre la prueba no es de esto
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None):
            k._sync_secrets()
        k.sec.upgrade_programs.assert_called_once()
        # lab de G1: si falla, no en cada vuelta (espera creciente) y se dice una vez
        k.sec.upgrade_programs.reset_mock()
        k.sec.upgrade_programs.side_effect = OSError(1, "Operation not permitted")
        k._mend_next = 0.0
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            k._sync_secrets()
            k._sync_secrets()
        self.assertEqual(k.sec.upgrade_programs.call_count, 1)
        self.assertIn("old programs", k.sec_state)
        self.assertEqual(out.getvalue().count("⚠"), 1)
        k.sec.upgrade_programs.side_effect = None
        k.sec.upgrade_programs.reset_mock()
        k._registered = lambda: False
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None):
            k._sync_secrets()
        k.sec.upgrade_programs.assert_not_called()

    # ── m18/m19: la generación ──
    def test_the_gate_takes_the_generation_from_the_open_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile() as f:
            k = selfprotect.Keeper.__new__(selfprotect.Keeper)
            k.sec = mock.Mock(files=set())
            st = os.stat(f.name)
            with mock.patch.object(selfprotect, "_totp_path", lambda: f.name), \
                    mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, dev: dev), \
                    mock.patch.object(bpflsm, "file_generation", lambda fd: 7):
                k.totp_inode = (st.st_dev, st.st_ino)
                self.assertEqual(k._totp_guard_key(), (st.st_dev, st.st_ino, 7))
            k2 = selfprotect.Keeper.__new__(selfprotect.Keeper)
            k2.sec = mock.Mock(files={(st.st_dev, st.st_ino, 9)})
            k2.totp_inode = (st.st_dev, st.st_ino)
            with mock.patch.object(selfprotect, "_totp_path", lambda: "/nonexistent"):
                self.assertEqual(k2._totp_guard_key(), (st.st_dev, st.st_ino, 9), "G2: no se pone 0 encima")

    def test_writing_the_secrets_file_registers_its_generation(self):
        import inspect
        src = inspect.getsource(selfprotect.Keeper._write_totp)
        self.assertIn("bpflsm.file_generation(fd)", src)
        self.assertIn("self.sec.add_file(*ino, gen)", src)
        self.assertIn("self._set_files(lambda: {(*ino, gen)} | self._extra_guard())", src)

    # ── m9: la segunda búsqueda en files ──
    def test_the_program_looks_twice_in_files(self):
        off = {"group_leader": 1, "start": 2, "map_id": 9, "i_ino": 64, "i_sb": 40, "s_dev": 16, "d_inode": 48,
               "tgid": 24, "f_inode": 32, "i_generation": 72}
        m = {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8}
        code = bpflsm.sec_open_program(off, m)
        n = len(code) // 8
        files_loads = [i for i in range(n) if code[8 * i] == 0x18 and code[8 * i + 1] >> 4 == 1 and
                       struct.unpack_from("<i", code, 8 * i + 4)[0] == m["files"]]
        self.assertEqual(len(files_loads), 2, "una búsqueda con generación y otra sin ella, aparte de las de who")

    # ── m3: el mismo conjunto, otra vez registrado ──
    def test_the_same_set_again_reads_the_secrets(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.state_lock = __import__("threading").Lock(), __import__("threading").RLock()
        k.events, k.auth, k.accts = [], {}, {"accounts": {}}
        k.sec, k.totp_wait, k.sec_state = mock.Mock(path=SET), True, "kernel"
        loaded = []

        def load():
            loaded.append(1)
            k.totp_wait = False
        k._load_held = load
        k._probe_ok = {5150}                 # n11 (rev-gatepin9): las sondas que ya había (del relevo) se suman, no se pierden
        with mock.patch.object(selfprotect, "is_service", lambda pid: True), \
                mock.patch.object(selfprotect.Keeper, "_handover_proof", lambda self, req: None):
            got = k._dispatch("secrets_handover", {"path": SET, "probes": [4242]}, 9)
        self.assertEqual((got["ok"], loaded), (True, [1]))
        self.assertIn(4242, k._probe_ok)
        self.assertIn(5150, k._probe_ok, "G4: se suman")

    def test_rev9_n12_the_probes_add_up_on_a_normal_handover_too(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.state_lock = __import__("threading").Lock(), __import__("threading").RLock()
        k.events, k.auth, k.accts = [], {}, {"accounts": {}}
        k.sec, k.totp_wait, k.sec_state = None, True, "waiting"
        k._probe_ok = {5150}

        def establish(force=False):
            k.sec = mock.Mock(path=SET)
        k._establish_secrets = establish
        with mock.patch.object(selfprotect, "is_service", lambda pid: True), \
                mock.patch.object(selfprotect.Keeper, "_handover_proof", lambda self, req: None):
            k._dispatch("secrets_handover", {"path": SET, "probes": [4242]}, 9)
        self.assertEqual(k._probe_ok & {4242, 5150}, {4242, 5150})

    # ── m7: el hilo con registered False ──
    def test_the_thread_hands_over_when_the_gate_lost_its_registration(self):
        tried = []
        for st, want in (({"started": 1, "registered": False}, 1), ({"started": 1, "registered": True}, 0),
                         ({"started": 1, "totp_wait": True}, 1)):
            tried.clear()
            with mock.patch.dict(selfprotect._relay_seen, {"marks": None}), \
                    mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st), \
                    mock.patch.object(selfprotect, "_try_handover", lambda s: tried.append(s)), \
                    mock.patch.object(selfprotect, "_refresh_seen", lambda s: None):
                selfprotect._secrets_relay_once()
            self.assertEqual(len(tried), want, st)

    # ── m15: sin respuesta, el suyo queda registrado ──
    def test_no_answer_keeps_its_own_set_registered(self):
        k = _Maps()
        gk = bpflsm.who_key(777, bpflsm.ROLE_GATE, 88)

        def ask(req, timeout=3.0):
            return {"set": SET, "totp_wait": True} if req["op"] == "secrets_state" else None
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(selfprotect, "set_ids", lambda path: {"who": 1}), \
                mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete):
            got = selfprotect.hand_set(SET, 31, 777, ask=ask)
        self.assertEqual(got["why"], "no answer")
        self.assertIn(gk, k.m.get(31, {}))

    # ── G3 y m17: el veredicto de huérfano ──
    def gate_with(self, verdict, ident=None):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events, k.sec, k._handover, k.totp_inode = [], None, None, None
        k._me = lambda: (1, 2)
        k.creating = lambda: contextlib.nullcontext()
        k._load_held = lambda: None
        k._record_set = lambda sec=None: True
        k._record_intent = lambda name: True
        k._intent_for_wait = lambda: None
        k._mark_made = lambda sec: None
        k.auth = getattr(k, "auth", None) or {}
        k._totp_guard_key = lambda: (*k.totp_inode, 77)
        k._extra_guard = lambda: set()          # sin tpm-auth.key en este disco de mentira
        made = []
        self.listed = []
        guard = mock.Mock(path=SET2)
        guard.generation, guard.anchors = lambda: 3, dict

        def set_files(files, gen=None):         # como SecretGuard: con la generación de antes de calcular la lista
            self.assertEqual(gen, 3)
            self.listed.append(set(files))
            return True
        guard.set_files = set_files
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(bpflsm, "anchor_entries", lambda root=None: None), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_set_orphan", lambda p: verdict), \
                mock.patch.object(selfprotect, "_drop_unlocked", lambda: None), \
                mock.patch.object(selfprotect, "_totp_ident", lambda: ident), \
                mock.patch.object(selfprotect, "set_foreign_why", lambda path, registered=False: None), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "arx" if verdict is None else "none"), \
                mock.patch.object(bpflsm.SecretGuard, "create",
                                  lambda me, pin=True, name=None: made.append(me) or guard):
            k._establish_secrets()
        return k, made

    def test_orphan_without_a_secrets_file_gets_a_new_set_and_an_event(self):
        k, made = self.gate_with("orphan")
        self.assertEqual(len(made), 1)
        self.assertEqual(k.events[0]["action"], "self_set_orphan")

    def test_a_file_the_left_set_does_not_list_is_guarded_and_said(self):
        """Lab de gatepin (rc3 → la rama, tras quitar Arx sin salida en orden y reinstalarlo sin reiniciar): un fichero de
        secretos que el conjunto que quedó no lista, sin nadie vivo. Esperar lo dejaba sin guardar con el gate parado (y
        el gate ya lo había leído al arrancar): se guarda en un conjunto nuevo y se dice en crítico (G3)."""
        k, made = self.gate_with("unlisted", ident=(5, 42))
        self.assertEqual((len(made), k.sec_state), (1, "kernel"))
        self.assertEqual(self.listed, [{(5, 42, 77)}], "el fichero de ahora, en el conjunto nuevo")
        self.assertEqual(k.events[0]["action"], "self_secrets_unlisted")
        got = selfprotect.findings([dict(k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "crit")

    def test_held_by_someone_alive_waits_without_events(self):
        with mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None):
            k, made = self.gate_with(None)
        self.assertEqual((made, k.events, k.sec_state), ([], [], "waiting"))

    def test_held_alive_but_not_the_recorded_one_is_not_waited_for(self):
        """P1 (rev-pinancla): quien lo sujeta se lee de su propio «who»; sin ser el anotado, no se espera y se dice."""
        with mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: "not the recorded set"):
            k, made = self.gate_with(None)
        self.assertEqual((len(made), k.sec_state), (1, "kernel"))
        self.assertEqual((k.events[0]["action"], k.events[0]["why"]), ("self_set_not_arx", "not the recorded set"))


class N6TheRelayPassesItsCounters(unittest.TestCase):
    def test_the_highest_of_each(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.accts = {"accounts": {"mperez": {}, "ana": {}}}
        e, now = k._seen_now()
        day = str(int(now // 86400))
        k.auth = {"counters": {"mperez": 100, "ana": 50},
                  "fails": {"ana": {"local": {"e": e, "streak": 1, "until": now + 10, "days": {day: 1}}}}}
        k._persist_auth = lambda now=False: None
        k._merge_auth({"counters": {"mperez": 120, "ana": 40, "intruso": 999}, "sk_counters": {"k1": 7},
                       "fails": {"ana": {"local": {"e": e, "streak": 3, "until": now + 5, "days": {day: 3}},
                                         "telegram": {"e": e, "streak": 2, "until": now + 99, "days": {day: 2}}}}})
        self.assertEqual(k.auth["counters"], {"mperez": 120, "ana": 50})
        self.assertEqual(k.auth["sk_counters"], {"k1": 7})
        self.assertEqual(k.auth["fails"]["ana"], {
            "local": {"e": e, "streak": 3, "until": now + 10, "days": {day: 3}},
            "telegram": {"e": e, "streak": 2, "until": now + 99, "days": {day: 2}}})

    def test_they_travel_with_the_handover(self):
        r = gaterelay.Relay([SET], b"k" * 16, {})
        k = mock.Mock()
        k.state_lock = __import__("threading").RLock()
        k.auth = {"counters": {"mperez": 9}, "fails": {}}
        r.keeper = k
        self.assertEqual(r.auth_for_gate(), {"counters": {"mperez": 9}, "fails": {}, "sk_counters": {}})


if __name__ == "__main__":
    unittest.main()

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
import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, gate, gaterelay, modguard, selfprotect  # noqa: E402

SET = "/sys/fs/bpf/arx-sec-77"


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
            elif op == 0x1D:
                if r[dst] == r[src]:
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
           "tgid": 24}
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


class GuardianLeavesTheRelay(unittest.TestCase):
    WHO, OCC = 31, 32
    ME = (900, 55)

    def setUp(self):
        self.k = _Maps()
        self.k.update(self.WHO, bpflsm.who_key(self.ME[0], bpflsm.ROLE_GUARD, self.ME[1]), b"\1\0\0\0")
        self.k.update(self.OCC, struct.pack("<I", 0), b"\1\0\0\0")
        self.calls: list = []
        for obj, name, fn in (
                (bpflsm, "secret_sets", lambda root=None: [SET]),
                (bpflsm, "obj_get", lambda path, flags=0: self.WHO if path.endswith("/who") else self.OCC),
                (bpflsm, "map_update", self.k.update), (bpflsm, "map_delete", self.k.delete),
                (bpflsm, "map_items", self.k.items),
                (selfprotect, "_stat", lambda pid: (1, self.ME[1]) if pid == self.ME[0] else (1, 99)),
                (selfprotect.os, "getpid", lambda: self.ME[0]),
                (selfprotect.os, "close", lambda fd: None),
                (selfprotect, "_release_gate_backend", lambda path: self.calls.append(("release", path))),
                (selfprotect, "_relay_failed", lambda path, why: self.calls.append(("failed", why)))):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def leave(self, why, relay, unwanted=None):
        def start(path, who_fd):
            self.calls.append(("start", path))
            if relay is None:
                self.k.update(who_fd, bpflsm.who_key(4242, bpflsm.ROLE_RELAY, 7), b"\1\0\0\0")
            return relay
        with mock.patch.object(selfprotect, "_start_relay", start), \
                mock.patch.object(selfprotect, "_relay_unwanted", lambda: unwanted):
            selfprotect.guardian_leave_secrets(why)

    def test_removing_or_going_back_needs_no_relay(self):
        for what in ("removal", "downgrade"):
            self.setUp()
            self.calls.clear()
            self.leave("package", None, unwanted=what)
            self.assertEqual(self.calls, [("release", SET)], what)       # sin relevo y sin «falló»

    def test_a_transaction_it_cannot_read_is_said(self):
        self.leave("package", None, unwanted="transaction: OSError")
        self.assertEqual(self.calls, [("release", SET), ("failed", "transaction: OSError")])

    def test_an_update_leaves_the_relay_and_never_a_vacant_set(self):
        self.leave("package", None)
        self.assertEqual(self.calls, [("start", SET)])
        self.assertEqual(list(self.k.m[self.WHO]), [bpflsm.who_key(4242, bpflsm.ROLE_RELAY, 7)])   # el relevo
        self.assertIn(struct.pack("<I", 0), self.k.m[self.OCC])                                  # ocupado

    def test_without_the_relay_the_backend_stops_denying_before_the_guardian_goes(self):
        self.leave("package", "systemd-run: failed")
        self.assertEqual(self.calls, [("start", SET), ("release", SET), ("failed", "systemd-run: failed")])
        self.assertNotIn(struct.pack("<I", 0), self.k.m[self.OCC])                               # vacante

    def test_other_exits_do_not_leave_a_relay(self):
        for why in ("shutdown", "unlocked", "off", None):
            self.calls.clear()
            self.setUp()
            self.leave(why, None)
            self.assertEqual(self.calls, [], why)


class StartRelay(unittest.TestCase):
    """_start_relay: systemd-run (hasta READY), el proceso comprobado, su registro y que diga que sujeta el conjunto."""
    WHO = 31

    def run_with(self, rc=0, argv=("python3", "/usr/lib/arx/arx.pyz", "gate", "relay"), cgroup=None, states=None):
        k = _Maps()
        stopped = []
        states = list(states or [{"pid": 4242, "phase": "holding"}])
        cg = cgroup or selfprotect._unit_cgroup(gaterelay.UNIT)
        with mock.patch.object(gate, "_main_exec", lambda: "/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz"), \
                mock.patch.object(selfprotect.runcmd, "run",
                                  lambda cmd, **kw: mock.Mock(returncode=rc, stderr="nope", stdout="")), \
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: 4242), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 77)), \
                mock.patch.object(selfprotect, "_arx_argv", lambda pid: list(argv)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cg), \
                mock.patch.object(gaterelay, "read_state", lambda path=None: states.pop(0) if len(states) > 1
                                  else states[0]), \
                mock.patch.object(selfprotect, "_stop_relay", lambda: stopped.append(1)), \
                mock.patch.object(selfprotect.time, "sleep", lambda s: None), \
                mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(selfprotect.os, "unlink", lambda p: None):
            why = selfprotect._start_relay(SET, self.WHO)
        return why, k.m.get(self.WHO, {}), stopped

    def test_registered_when_it_holds(self):
        why, who, stopped = self.run_with()
        self.assertIsNone(why)
        self.assertEqual(list(who), [bpflsm.who_key(4242, bpflsm.ROLE_RELAY, 77)])
        self.assertFalse(stopped)

    def test_not_registered_if_it_is_not_the_relay(self):
        why, who, stopped = self.run_with(argv=("python3", "/tmp/x.py"))
        self.assertEqual((why, who, bool(stopped)), ("unverified", {}, True))
        why, who, stopped = self.run_with(cgroup="/user.slice/user-0.slice/session-1.scope")
        self.assertEqual((why, who, bool(stopped)), ("unverified", {}, True))

    def test_out_again_if_it_does_not_hold(self):
        why, who, stopped = self.run_with(states=[{"pid": 4242, "phase": "failed", "why": "hold: EPERM"}])
        self.assertIn("did not hold", why)
        self.assertEqual(who, {})
        self.assertTrue(stopped)

    def test_systemd_run_failing(self):
        why, who, _stopped = self.run_with(rc=1)
        self.assertTrue(why.startswith("systemd-run"))
        self.assertEqual(who, {})


class RelayAtWork(unittest.TestCase):
    """El relevo: late, apunta lo negado, comprueba el gate nuevo, se lo pasa y sale; o se va con una parada aceptada
    dejando de latir."""
    WHO, OCC, HB, DENIED = 41, 42, 43, 44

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
                              (bpflsm, "take_denials", lambda fd: [self.denials.pop(0)] if self.denials else []),
                              (gate, "_cgroup_names", lambda root=None: {4711: "web.service", 4712: "user-1001.slice"}),
                              (gate, "_append_events", lambda items, path=None: self.written.extend(items)),
                              (gate, "_kernel_paths", lambda items: items),
                              (gaterelay, "write_state", lambda st, path=None: None)):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)
        self.r = gaterelay.Relay(SET, self.key, {"since": 1000.0})
        self.r.who, self.r.occ, self.r.hb, self.r.denied = self.WHO, self.OCC, self.HB, self.DENIED

    def test_it_keeps_beating(self):
        self.r.beat()
        beat = struct.unpack("<Q", self.k.m[self.HB][struct.pack("<I", 0)])[0]
        self.assertLess(abs(beat - __import__("time").monotonic_ns()), 10 ** 9)

    def test_what_the_kernel_denies_goes_to_the_gate_log(self):
        self.denials[:] = [{"cgroup": 4711, "n": 3, "ino": 99}, {"cgroup": 4712, "n": 1, "ino": 98}]
        self.assertEqual(self.r.drain() + self.r.drain(), 4)
        self.assertEqual([e["who"] for e in self.written],
                         [{"kind": "service", "unit": "web.service", "rule": "bpf-lsm"},
                          {"kind": "session", "uid": 1001, "rule": "bpf-lsm"}])
        self.assertTrue(all(e["action"] == "denied" and e["relay"] for e in self.written))
        self.assertIn("durante la sustitución del gate", self.written[0]["why"])
        self.assertEqual(self.r.gap()["n"], 4)
        self.assertEqual(self.r.gap()["units"], {"web.service": 3, "uid 1001": 1})

    def test_hands_the_set_to_the_verified_gate_and_finishes(self):
        asked = []

        def ask(req, timeout=3.0):
            asked.append(req)
            self.k.delete(self.WHO, self.key)        # el gate adopta y en su repaso quita al relevo de «who»
            return {"ok": True}
        self.denials[:] = [{"cgroup": 4711, "n": 2, "ino": 7}]
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(gaterelay, "verify_gate", lambda pid, unproven=None: None), \
                mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 50), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 12}), \
                mock.patch.object(gaterelay.os, "close", lambda fd: None):
            self.assertEqual(self.r.step(2000.0), "done")
        self.assertIn(bpflsm.who_key(777, bpflsm.ROLE_GATE, 88), self.k.m[self.WHO])   # el gate, registrado
        self.assertEqual(asked[0]["op"], "secrets_handover")
        self.assertEqual(asked[0]["path"], SET)
        self.assertEqual(asked[0]["gap"]["n"], 2)

    def test_while_the_gate_takes_it_the_phase_says_so(self):
        """«handing» mientras el gate lo adopta (desde ahí el conjunto es suyo); si no contesta, otra vez «holding»."""
        phases = []
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0:
                                  phases.append(self.r.state["phase"]) or None), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 50), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 12}), \
                mock.patch.object(gaterelay.os, "close", lambda fd: None):
            self.r.state["phase"] = "holding"
            self.assertFalse(self.r.handover(777))
        self.assertEqual((phases, self.r.state["phase"]), (["handing"], "holding"))

    def test_a_gate_that_fails_the_check_is_not_handed_anything(self):
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 88)), \
                mock.patch.object(gaterelay, "verify_gate", lambda pid, unproven=None: "foreign"), \
                mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: self.fail("asked")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(self.r.step(2000.0))
        self.assertEqual(list(self.k.m[self.WHO]), [self.key])
        self.assertEqual(self.r.state["why"], "foreign")

    def test_leaving_stops_the_backend_and_vacates(self):
        self.r.leave("shutdown")
        beat = struct.unpack("<Q", self.k.m[self.HB][struct.pack("<I", 0)])[0]
        self.assertEqual(beat, bpflsm.BEAT_RELEASED)
        self.assertEqual(self.k.m[self.WHO], {})
        self.assertNotIn(struct.pack("<I", 0), self.k.m[self.OCC])

    def test_it_only_thinks_it_was_taken_off_when_the_kernel_says_so(self):
        """Fuera de «who» solo con ENOENT; un error de lectura no le hace irse (dejaría el conjunto con un muerto)."""
        def raising(err):
            def f(*a, **kw):
                raise bpflsm.BpfError(err, os.strerror(err))
            return f
        with mock.patch.object(bpflsm, "_elem", raising(2)):
            self.assertFalse(self.r.registered())
        with mock.patch.object(bpflsm, "_elem", raising(5)):
            self.assertTrue(self.r.registered())

    def test_released_beat_means_the_pinned_program_allows(self):
        """La resta sin signo del programa (ahora − latido) con el latido «en el futuro» pasa del plazo."""
        now = 5 * 10 ** 9
        self.assertGreater((now - bpflsm.BEAT_RELEASED) % (1 << 64), bpflsm.GATE_GRACE_NS)


class RelayDecides(unittest.TestCase):
    """Se va solo por lo que dejaría irse al guardián, salvo la propia actualización: para eso está."""

    def decide(self, why, targets):
        policy = mock.Mock(decide=lambda: why)
        from arx.modules import upgrade_permit
        with mock.patch.object(upgrade_permit, "transaction_packages", lambda strict=False: targets):
            return gaterelay.decide(policy)

    def test_an_update_does_not_make_it_leave(self):
        self.assertIsNone(self.decide("package", [("/var/cache/apt/archives/arx.deb", "0.1.3")]))

    def test_removing_arx_with_the_permit_does(self):
        self.assertEqual(self.decide("package", []), "remove")

    def test_shutdown_window_off_and_refusals(self):
        for why in ("shutdown", "unlocked", "off", None):
            self.assertEqual(self.decide(why, []), why)


class RelayChecksTheGate(unittest.TestCase):
    def check(self, intact, ctime=100.0, tampered=None, foreign=((), ())):
        with mock.patch.object(selfprotect, "_ambiguous", {}), mock.patch.object(selfprotect, "_forged", {}), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: True), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: foreign), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda pid: tampered), \
                mock.patch.object(selfprotect, "_arx_argv",
                                  lambda pid: ["python3", "-I", "-S", "/usr/lib/arx/arx.pyz", "gate", "run"]), \
                mock.patch.object(gaterelay.os, "readlink", lambda p: "/usr/bin/python3.12"), \
                mock.patch("arx.modules.provenance.package_of", lambda p: "pkg"), \
                mock.patch("arx.modules.provenance.intact", lambda p, pkg: intact.get(p)), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 20000)), \
                mock.patch.object(gaterelay, "_boot_wall", lambda: 0.0), \
                mock.patch.object(gaterelay.os, "stat", lambda p: mock.Mock(st_ctime=ctime)):
            unproven: list = []
            return gaterelay.verify_gate(777, unproven), unproven

    PYZ, EXE = "/usr/lib/arx/arx.pyz", "/usr/bin/python3.12"

    def test_intact_code_passes(self):
        self.assertEqual(self.check({self.PYZ: True, self.EXE: True}), (None, []))

    def test_changed_code_does_not(self):
        why, _ = self.check({self.PYZ: False, self.EXE: True})
        self.assertIn("program changed", why)
        why, _ = self.check({self.PYZ: True, self.EXE: False})
        self.assertIn("interpreter changed", why)

    def test_unprovable_passes_and_is_said(self):
        self.assertEqual(self.check({self.PYZ: None, self.EXE: True}), (None, [self.PYZ]))

    def test_program_swapped_after_the_gate_started(self):
        why, _ = self.check({self.PYZ: True, self.EXE: True}, ctime=500.0)    # el proceso nació a los 200 s
        self.assertIn("after the gate started", why)

    def test_the_same_criterion_as_the_guardians_handover(self):
        self.assertEqual(self.check({}, foreign=(["/run/systemd/system/arx-gate.service.d/x.conf"], []))[0], "foreign")
        self.assertEqual(self.check({}, tampered="ld.so.preload")[0], "ld.so.preload")


class TheGateTakesItFromTheRelay(unittest.TestCase):
    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events = []
        return k

    def test_only_the_relay_registered_in_that_set(self):
        cg = selfprotect._unit_cgroup(gaterelay.UNIT)
        reg = {bpflsm.who_key(5150, bpflsm.ROLE_RELAY, 3)}
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cg), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 3)), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 9), \
                mock.patch.object(bpflsm, "_elem", lambda cmd, fd, key, value=None, flags=0:
                                  b"\1\0\0\0" if key in reg else None), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            self.assertTrue(selfprotect.relay_sender(5150, SET))
            self.assertFalse(selfprotect.relay_sender(5151, SET))           # no registrado
            self.assertFalse(selfprotect.relay_sender(5150, "/tmp/x"))      # no es un conjunto
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/evil.service"):
            self.assertFalse(selfprotect.relay_sender(5150, SET))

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

    def test_the_guardian_turns_it_into_a_finding(self):
        got = selfprotect.findings([{"at": 5.0, "action": "self_gate_relay", "n": 2, "units": {"web.service": 2},
                                     "stops": 0}])
        self.assertEqual([(f["sev"], f["kind"]) for f in got], [("high", "self_tamper")])
        self.assertIn("web.service (2)", got[0]["detail"])
        self.assertEqual(selfprotect.findings([{"at": 5.0, "action": "self_gate_relay", "n": 0, "stops": 0}]), [])


class RelayFindings(unittest.TestCase):
    """Lo que dice el guardián del relevo: muerto con el conjunto todavía suyo, crítico; muerto después de pasarlo
    (ya fuera de «who»), nada; sin gate en el plazo, crítico; sin relevo, alto."""

    def findings(self, state, alive, registered):
        with mock.patch.object(gaterelay, "read_state", lambda path=None: state), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 9) if alive else None), \
                mock.patch.object(selfprotect, "_relay_still_registered", lambda s: registered):
            return [(f["sev"], f["fp_key"].split("|")[1]) for f in selfprotect.relay_findings()]

    def test_killed_while_holding(self):
        st = {"phase": "holding", "pid": 5, "start": 9, "since": 100, "set": SET}
        self.assertEqual(self.findings(st, False, True), [("crit", "relay_killed")])

    def test_killed_after_handing_over_is_nothing(self):
        st = {"phase": "holding", "pid": 5, "start": 9, "since": 100, "set": SET}
        self.assertEqual(self.findings(st, False, False), [])

    def test_late_and_failed(self):
        self.assertEqual(self.findings({"phase": "holding", "pid": 5, "start": 9, "since": 100, "late": True}, True,
                                       True), [("crit", "relay_late")])
        self.assertEqual(self.findings({"phase": "failed", "why": "x", "at": 100}, False, False),
                         [("high", "relay_failed")])
        self.assertEqual(self.findings({"phase": "done", "pid": 5}, False, False), [])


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
                mock.patch("arx.modules.provenance.package_of", lambda p: None), \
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
        """Lo que hace el relevo en cada repaso (lo negado, el gate nuevo, su comprobación, la decisión de una parada)
        no importa nada de Arx que no esté ya cargado."""
        self.preload()
        gaterelay.guard_imports()
        k = _Maps()
        r = gaterelay.Relay(SET, b"k" * 16, {"since": 0.0})
        r.who, r.occ, r.hb, r.denied = 1, 2, 3, 4
        with mock.patch.object(bpflsm, "take_denials", lambda fd: [{"cgroup": 1, "n": 1, "ino": 2}]), \
                mock.patch.object(bpflsm, "map_update", k.update), mock.patch.object(bpflsm, "map_delete", k.delete), \
                mock.patch.object(bpflsm, "map_items", k.items), \
                mock.patch.object(bpflsm, "_elem", lambda *a, **kw: b"\1\0\0\0"), \
                mock.patch.object(gate, "_append_events", lambda items, path=None: None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: 777), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 5)), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {}), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: ([], [])), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda pid: None), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: True), \
                mock.patch.object(selfprotect, "_arx_argv", lambda pid: None), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(r.drain(), 1)
            self.assertIsNone(r.step(100.0))           # el gate no pasa la comprobación (no corre el .pyz)
            r.leave("shutdown")
        from arx.modules import upgrade_permit
        with mock.patch.object(upgrade_permit, "transaction_packages", lambda strict=False: []):
            self.assertEqual(gaterelay.decide(mock.Mock(decide=lambda: "package")), "remove")


class ModuleGuardWhileArxCreates(unittest.TestCase):
    """Revisión Z2, el programa del guardián de módulos ejecutado: con la clave (mapa, 0) puesta, ningún mapa se da por
    su id a quien no es Arx (un mapa recién creado tiene id antes de que Arx lo apunte); sin ella, como siempre. Lo
    negado así queda apuntado con el id pedido."""
    OFF = {"arg": {"bpf": 0, "attr": 1}}
    MAPS = {"ids": 3, "procs": 4, "denied": 5, "hold": 6}
    KEYS = {"ids": 8, "procs": 4, "denied": 4, "hold": 4}
    ARX, OTHER = 300, 400

    def run_prog(self, pid, mid, cmd=modguard.BPF_MAP_GET_FD_BY_ID, held=False, arx_ids=()):
        tables = {"ids": {struct.pack("<II", modguard.OBJ_MAP, i): b"\1\0\0\0" for i in arx_ids},
                  "procs": {struct.pack("<I", self.ARX): b"\1\0\0\0"}}
        if held:
            tables["ids"][struct.pack("<II", modguard.OBJ_MAP, 0)] = b"\1\0\0\0"
        vm = ByteVM(self.MAPS, tables, self.KEYS, pid)
        ctx, attr = 0x1000, 0x2000
        vm.put(ctx, 8, cmd)
        vm.put(ctx + 8, 8, attr)
        vm.put(attr, 4, mid)
        code = modguard.bpf_program(self.OFF, self.MAPS["ids"], self.MAPS["procs"], self.MAPS["denied"],
                                    hold_fd=self.MAPS["hold"])
        return vm.run(code, ctx), tables

    def test_as_always_without_the_hold(self):
        self.assertEqual(self.run_prog(self.OTHER, 77)[0], "allow")                  # un mapa que no es de Arx
        self.assertEqual(self.run_prog(self.OTHER, 77, arx_ids=(77,))[0], "deny")     # uno de Arx
        self.assertEqual(self.run_prog(self.ARX, 77, arx_ids=(77,))[0], "allow")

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
                         protect_ids=lambda fds: log.append(("ids", tuple(fds))), hold_attempts=lambda: [])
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
        """Uno provisional sujeta (clave (mapa, 0)) mientras nacen los mapas de sesión y el de verdad; el de verdad
        apunta sus ids antes de que el provisional se vaya."""
        log = []

        class FakeMG:
            n = 0

            def __init__(self, maps=None):
                FakeMG.n += 1
                self.name = "boot" if FakeMG.n == 1 else "real"
                self.ids = set()
                log.append(("new", self.name, maps))

            def protect(self, procs):
                log.append(("procs", self.name))

            def hold(self):
                log.append(("hold", self.name))

            def protect_ids(self, fds):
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
        k.mg, k.sg, k.bt, k.kc, k.extra_fds = None, None, None, None, None
        k._session_maps = lambda: log.append(("session maps",)) or "MAPS"
        with mock.patch.object(modguard, "ModGuard", FakeMG):
            k._new_modguard(procs={1: 1})
        self.assertEqual(log, [("new", "boot", None), ("procs", "boot"), ("hold", "boot"), ("session maps",),
                               ("new", "real", "MAPS"), ("procs", "real"), ("ids", "real"), ("close", "boot")])
        self.assertEqual(k.mg.name, "real")

    def test_the_gate_creates_its_backend_under_it(self):
        with open(gate.__file__, encoding="utf-8") as f:
            src = f.read()
        body = src[src.index("    def bpf_sync(self)"):src.index("    def _bpf_drop(self)")]
        self.assertIn("with self._creating():\n                    self.bpf = bpflsm.Enforcer()\n"
                      "                    self._guard_new_backend()", body)
        run = src[src.index("def run_service("):src.index("def _leave_if_final(")]
        self.assertLess(run.index("keeper.sync()"), run.index("g.bpf_sync()"))
        self.assertLess(run.index("keeper.sync()"), run.index("g.brake_sync()"))


if __name__ == "__main__":
    unittest.main()

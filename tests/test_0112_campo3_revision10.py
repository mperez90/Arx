"""0.1.2 · rev-deteccion10, sobre la sonda de Samba: Arx no marca por su identidad, no por su cgroup (1); el aviso del
principal nunca cae en el tope (2); un mapa nuevo empieza de cero y, con marcas perdidas sin barrer, nada cuenta (3);
todo destino de un ATTACH queda marcado (4); en x86 un int3 solo vale donde hay un uprobe registrado (5); y lo que dio
«ok» queda atado a su contenido (6).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import bpflsm, smbprobe, uprobes  # noqa: E402
from test_0112_campo3_revision7 import CLEAN_MAPS, LIBC, OFF_T, MainAdmission, _insns  # noqa: E402
from test_0112_identidad_arx import IdentVM  # noqa: E402

TARGET, ME, CTX = 0x10000, 0x20000, 0x30000
TICK = bpflsm.NSEC_PER_TICK


class HookVM(IdentVM):
    """Lo que el programa escribe por el puntero de un valor (el contador de over) se queda en el mapa."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.addr: dict = {}

    def helper(self, n, r):
        if n == bpflsm.HELPER_MAP_LOOKUP:
            name = self._name(r[1])
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(self.keysize[name]))
            val = self.tables.setdefault(name, {}).get(key)
            if val is None:
                return 0
            if (name, key) not in self.addr:
                a, self.heap = self.heap, self.heap + 64
                for i, byte in enumerate(val):
                    self.mem[a + i] = byte
                self.addr[(name, key)] = a
            return self.addr[(name, key)]
        return super().helper(n, r)

    def value(self, name, key):
        a = self.addr.get((name, key))
        if a is None:
            return self.tables.get(name, {}).get(key)
        return bytes(self.mem.get(a + i, 0) for i in range(self.valsize[name]))

    def run(self, code: bytes, ctx: int) -> int:
        """El de IdentVM, con los saltos de 32 bits y entre registros que usan estos programas."""
        m64 = (1 << 64) - 1
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(5000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if op in (0x16, 0x56):                       # jeq32 / jne32 imm
                if ((r[dst] & 0xFFFFFFFF) == (imm & 0xFFFFFFFF)) == (op == 0x16):
                    pc += off
            elif op in (0x1D, 0x5D):                     # jeq / jne reg
                if (r[dst] == r[src]) == (op == 0x1D):
                    pc += off
            elif op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = imm & m64
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & m64
            elif op == 0x57:
                r[dst] &= imm & m64
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x37:
                r[dst] //= imm
            elif op in (0x79, 0x61):
                r[dst] = self.get(r[src] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
            elif op in (0x7A, 0x62):
                self.put(r[dst] + off, 8 if op == 0x7A else 4, imm & m64)
            elif op == 0xDB:
                self.put(r[dst] + off, 8, self.get(r[dst] + off, 8) + r[src])
            elif op == 0x18:
                r[dst] = ("map", imm)
                pc += 1
            elif op in (0x15, 0x55):
                if (r[dst] == (imm & m64)) == (op == 0x15):
                    pc += off
            elif op == 0x05:
                pc += off
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                return r[0]
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")


CRED, CSS, CG, KN, CGID = 0x40000, 0x41000, 0x42000, 0x43000, 555


def hook_vm(me_tgid=4242, me_ticks=50, mode=smbprobe.PTRACE_MODE_ATTACH, ident=(), full=(), thread=False, uid=0):
    vm = HookVM(OFF_T, {"tainted": 8, "ident": 5, "lost": 4, "any": 3}, {"tainted": 16, "ident": 16, "lost": 8, "any": 4},
                {"tainted": smbprobe.TAINT_VAL, "ident": 4, "lost": 8, "any": 8}, current=ME, full=full)
    vm.task(TARGET, 777, 900 * TICK)                                       # el destino: un proceso de root
    vm.put(TARGET + OFF_T["real_cred"], 8, CRED)
    vm.put(CRED + OFF_T["cred_uid"], 4, uid)
    for at, field, to in ((TARGET, "cgroups", CSS), (CSS, "dfl_cgrp", CG), (CG, "kn", KN)):
        vm.put(at + OFF_T[field], 8, to)
    vm.put(KN + OFF_T["kn_id"], 8, CGID)                                   # el cgroup del destino
    if thread:
        vm.task(ME + 0x4000, me_tgid, me_ticks * TICK)
        vm.task(ME, me_tgid, (me_ticks + 5) * TICK, leader=ME + 0x4000)
    else:
        vm.task(ME, me_tgid, me_ticks * TICK)
    vm.put(CTX, 8, TARGET)
    vm.put(CTX + 8, 8, mode)
    vm.tables["ident"] = {bpflsm.ident_key(t, s): struct.pack("<I", 1) for t, s in ident}
    vm.tables["any"] = {struct.pack("<I", 0): bytes(8)}
    return vm


KEY_777 = struct.pack("<IIQ", 777, 0, 900)


class HookByIdentity(unittest.TestCase):
    """1 y 4, con el programa del gancho ejecutado."""

    def prog(self, task_btf=False):
        return smbprobe.ptrace_program(OFF_T, 8, 5, (4, 3), task_btf=task_btf)

    def test_4_any_target_of_an_attach_is_marked_with_who_and_its_start(self):
        for btf in (False, True):
            vm = hook_vm()
            self.assertEqual(vm.run(self.prog(btf), CTX), 0)                  # nunca niega
            val = vm.tables["tainted"][KEY_777]
            by, mode, by_start = struct.unpack_from("<IIQ", val)
            self.assertEqual((by, mode, by_start), (4242, smbprobe.PTRACE_MODE_ATTACH, 50))
            self.assertEqual(val[16:23], b"intruso")

    def test_4_reading_is_not_marked(self):
        vm = hook_vm(mode=0x01)                                               # PTRACE_MODE_READ
        vm.run(self.prog(), CTX)
        self.assertNotIn("tainted", vm.tables)

    def test_1_arx_by_its_identity_does_not_mark_and_a_cgroup_does_not_make_anyone_arx(self):
        for btf in (False, True):
            vm = hook_vm(ident={(4242, 50)})                                  # el gate: su tgid y su arranque
            vm.run(self.prog(btf), CTX)
            self.assertNotIn(KEY_777, vm.tables.get("tainted", {}))
            vm = hook_vm(ident={(4242, 50)}, thread=True)                     # un hilo suyo: el arranque del líder
            vm.run(self.prog(btf), CTX)
            self.assertNotIn(KEY_777, vm.tables.get("tainted", {}))
            vm = hook_vm(ident={(4242, 49)})                                  # su número, otro proceso
            vm.run(self.prog(btf), CTX)
            self.assertIn(KEY_777, vm.tables["tainted"])
        self.assertNotIn(bpflsm.HELPER_ANCESTOR_CGROUP, [i[3] for i in _insns(self.prog()) if i[0] == 0x85])

    def test_3_a_mark_that_does_not_fit_is_counted_by_the_cgroup_of_its_target(self):
        cg = struct.pack("<Q", CGID)
        vm = hook_vm(full={"tainted"})
        self.assertEqual(vm.run(self.prog(), CTX), 0)
        self.assertEqual(vm.value("lost", cg), struct.pack("<Q", 1))           # A1: su cgroup, nuevo en el mapa
        vm = hook_vm(full={"tainted"})
        vm.tables["lost"] = {cg: struct.pack("<Q", 4)}                         # ya estaba (el de smbd, sembrado)
        vm.run(self.prog(), CTX)
        self.assertEqual(vm.value("lost", cg), struct.pack("<Q", 5))
        vm = hook_vm(full={"tainted", "lost"})                                 # ni su cgroup cabe: el contador común
        vm.run(self.prog(), CTX)
        self.assertEqual(vm.value("any", struct.pack("<I", 0)), struct.pack("<Q", 1))
        vm = hook_vm()
        vm.run(self.prog(), CTX)
        self.assertNotIn("lost", vm.tables)

    def test_a1_only_targets_with_real_uid_0_are_marked(self):
        vm = hook_vm(uid=1000)                                                 # una cuenta y sus propios procesos
        vm.run(self.prog(), CTX)
        self.assertNotIn("tainted", vm.tables)
        vm = hook_vm(uid=0)
        vm.run(self.prog(), CTX)
        self.assertIn(KEY_777, vm.tables["tainted"])

    def test_a1_a_freed_leader_leaves_the_map_and_a_thread_does_not(self):
        prog = smbprobe.task_free_program(OFF_T, 8)
        for pid, gone in ((777, True), (778, False)):
            vm = hook_vm()
            vm.put(TARGET + OFF_T["pid"], 4, pid)                              # 778: un hilo del proceso 777
            vm.tables["tainted"] = {KEY_777: bytes(smbprobe.TAINT_VAL)}
            deleted = []
            real = vm.helper

            def helper(n, r, vm=vm, real=real, deleted=deleted):
                if n == smbprobe.HELPER_MAP_DELETE:
                    deleted.append(bytes(vm.mem.get(r[2] + i, 0) for i in range(16)))
                    return 0
                return real(n, r)
            vm.helper = helper
            vm.run(prog, CTX)
            self.assertEqual(deleted, [KEY_777] if gone else [])

    def test_1_userspace_drops_only_marks_whose_accessor_is_arx_by_identity(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(tainted=9, ident_want={(4242, 50)}, by_exe={})
        m = {struct.pack("<IIQ", 100, 0, 5): struct.pack("<IIQ16s", 4242, 2, 51, b"arx-gate"),   # su número, otro
             struct.pack("<IIQ", 101, 0, 6): struct.pack("<IIQ16s", 4242, 2, 50, b"arx-gate")}   # el gate de verdad
        with mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: dict(m)), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: m.pop(k, None) is not None), \
                mock.patch.object(smbprobe, "_start", lambda pid: {100: "5", 101: "6"}.get(pid)), \
                mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            got = smbprobe.touched()
        self.assertEqual(list(got), [100])                                    # en el cgroup de Arx o no, sigue
        self.assertEqual(list(m), [struct.pack("<IIQ", 100, 0, 5)])

    def test_1_the_map_of_the_hook_holds_the_verified_identity(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(ident=5, ident_keys={(1, 1)})
        got = {}
        with mock.patch("arx.modules.selfprotect.arx_identity", lambda: {(4242, 50), (4343, 60)}), \
                mock.patch.object(bpflsm, "sync_ident", lambda fd, want, have: got.update(fd=fd, want=want,
                                                                                          have=have) or set(want)):
            smbprobe._fill_ident()
        self.assertEqual(got, {"fd": 5, "want": {(4242, 50), (4343, 60)}, "have": {(1, 1)}})
        self.assertEqual(smbprobe._live["ident_keys"], {(4242, 50), (4343, 60)})
        self.assertEqual(smbprobe._live["ident_want"], {(4242, 50), (4343, 60)})

    def test_the_hook_loads_by_btf_on_5_11_and_falls_back_if_the_kernel_refuses(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        tried = []

        def load(prog, attach, name):
            tried.append(bpflsm.HELPER_CURRENT_TASK_BTF in [i[3] for i in _insns(prog) if i[0] == 0x85])
            if tried[-1]:
                raise bpflsm.BpfError(22, "invalid")
            return 33, None
        seeded = []
        with mock.patch.object(bpflsm, "available", lambda: (True, "")), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 7), \
                mock.patch.object(bpflsm, "prog_load", load), mock.patch.object(bpflsm, "attach", lambda fd: 34), \
                mock.patch.object(smbprobe, "_fill_ident", lambda: set()), \
                mock.patch.object(smbprobe, "_seed_over", seeded.append), \
                mock.patch.object(smbprobe, "_restore_record", lambda: seeded.append("record")), \
                mock.patch.object(smbprobe, "mains", lambda pid: {pid} if pid else set()), \
                mock.patch.object(smbprobe, "_cgid", lambda pid: 55), \
                mock.patch.object(smbprobe, "_kernel", lambda: (6, 1)):
            smbprobe._live.update(any_seen=5, over_at={1: 1.0})
            self.assertEqual(smbprobe._hook_ptrace(OFF_T, 7, 100), 7)
        self.assertEqual(tried, [True, False, False])                        # el de ptrace dos veces; el de task_free
        self.assertEqual((smbprobe._live["any_seen"], smbprobe._live["over_at"]), (0, {}))   # 3: de cero
        self.assertEqual(seeded, [{55}, "record"])                           # A1: el cgroup de smbd; A3: el registro
        self.assertEqual((smbprobe._live["free_prog"], smbprobe._live["free_link"]), (33, 34))


class NothingCountsWithLostMarks(unittest.TestCase):
    """3 y A1: los programas que cuentan no cuentan mientras over_lost[su cgroup] != over_seen[su cgroup]; el barrido
    apunta over_seen cuando ya sacó a los principales de ese cgroup."""

    def test_the_counting_programs_compare_lost_and_seen_of_their_own_cgroup(self):
        for arch in ("x86_64", "aarch64"):
            for prog in (smbprobe.entry_program(4, smbprobe.ARG2_OFF[arch], off=OFF_T, exes_fd=6, mains_fd=7,
                                                tainted_fd=9, over_fds=(11, 12)),
                         smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5, off=OFF_T, exes_fd=6, mains_fd=7,
                                          tainted_fd=9, over_fds=(11, 12))):
                ins = _insns(prog)
                lost = [k for k, i in enumerate(ins) if i[0] == 0x18 and i[3] == 11]
                seen = [k for k, i in enumerate(ins) if i[0] == 0x18 and i[3] == 12]
                self.assertEqual((len(lost), len(seen)), (1, 1))
                self.assertIn((0x85, 0, 0, bpflsm.HELPER_CGROUP_ID), ins[lost[0] - 3:lost[0]])   # el de quien llama
                self.assertTrue(any(i[0] == 0x5D for i in ins[seen[0]:seen[0] + 10]))            # distintos: fuera

    def test_the_sweep_acknowledges_after_taking_the_mains_out_and_only_for_its_cgroup(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(mains=9, main_keys={100}, trusted={100}, untrusted={}, overflowed=set(), over_seen=4,
                              over_lost=None, fillers=[], fillers_told={})
        order = []
        with mock.patch.object(smbprobe, "mains", lambda pid: {100}), \
                mock.patch.object(smbprobe, "main_trust", lambda pid: []), \
                mock.patch.object(smbprobe, "_note_trust", lambda bad, ms=None: None), \
                mock.patch.object(smbprobe, "_fill_ident", lambda: order.append("ident") or set()), \
                mock.patch.object(smbprobe, "_cgid", lambda pid: 55), \
                mock.patch.object(smbprobe, "_seed_over", lambda cgs: order.append(("seed", cgs))), \
                mock.patch.object(smbprobe, "_cgroup_path", lambda cg: f"/system.slice/x{cg}.scope"), \
                mock.patch.object(smbprobe, "touched", dict), \
                mock.patch.object(smbprobe, "_start", lambda pid: "5"), \
                mock.patch.object(smbprobe, "overflow", lambda: {55: (2, 0), 66: (9, 1)}), \
                mock.patch.object(smbprobe, "_prune_over", lambda keep, now: order.append(("prune", keep))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: order.append(("del", fd)) or True), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: order.append(("upd", fd, k, v))):
            smbprobe._fill_mains(100)
        self.assertEqual(order, ["ident", ("seed", {55}), ("del", 9),
                                 ("upd", 4, struct.pack("<Q", 55), struct.pack("<Q", 2)),
                                 ("upd", 4, struct.pack("<Q", 66), struct.pack("<Q", 9)), ("prune", {55})])
        self.assertEqual(smbprobe._live["trusted"], set())
        f = [x for x in smbprobe.findings() if "filler" in x["fp_key"]]          # quien llena el mapa: su cgroup
        self.assertEqual(len(f), 1)
        self.assertIn("/system.slice/x66.scope", f[0]["detail"])
        self.assertIn("8", f[0]["detail"])

    def test_a1_another_cgroup_filling_the_maps_does_not_touch_the_count_of_smbd(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(mains=9, main_keys=set(), trusted=None, untrusted={}, overflowed=set(), over_seen=4,
                              fillers=[], fillers_told={})
        with mock.patch.object(smbprobe, "mains", lambda pid: {100}), \
                mock.patch.object(smbprobe, "main_trust", lambda pid: []), \
                mock.patch.object(smbprobe, "_note_trust", lambda bad, ms=None: None), \
                mock.patch.object(smbprobe, "_fill_ident", lambda: set()), \
                mock.patch.object(smbprobe, "_cgid", lambda pid: 55), \
                mock.patch.object(smbprobe, "_seed_over", lambda cgs: None), \
                mock.patch.object(smbprobe, "_cgroup_path", lambda cg: "/lxc.payload.c1"), \
                mock.patch.object(smbprobe, "touched", dict), \
                mock.patch.object(smbprobe, "_start", lambda pid: "5"), \
                mock.patch.object(smbprobe, "overflow", lambda: {55: (0, 0), 66: (4000, 0), 0: (12, 0)}), \
                mock.patch.object(smbprobe, "_prune_over", lambda keep, now: None), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: True), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: None):
            smbprobe._fill_mains(100)
        self.assertEqual(smbprobe._live["trusted"], {100})                    # smbd sigue contando
        self.assertEqual(len([x for x in smbprobe.findings() if "filler" in x["fp_key"]]), 2)

    def test_a1_the_cgroups_of_smbd_are_seeded_without_touching_what_they_already_hold(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(over_lost=4, over_seen=5)
        calls = []
        with mock.patch.object(bpflsm, "_elem", lambda cmd, fd, k, v=None, flags=0: calls.append((fd, k, v, flags))):
            smbprobe._seed_over({55})
        self.assertEqual(calls, [(fd, struct.pack("<Q", 55), struct.pack("<Q", 0), smbprobe.BPF_NOEXIST)
                                 for fd in (4, 5)])

    def test_a1_the_lru_drops_seen_cgroups_that_are_not_smbd_oldest_first(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        many = {cg: (1, 1) for cg in range(1, smbprobe.OVER_MAX)}
        many[3] = (5, 1)                                                      # aún sin ver: no sale
        smbprobe._live.update(over_lost=4, over_seen=5, over_at={cg: float(cg) for cg in many})
        gone = []
        with mock.patch.object(smbprobe, "overflow", lambda: dict(many)), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: gone.append((fd, struct.unpack("<Q", k)[0]))):
            smbprobe._prune_over({2}, 1e6)                                    # 2 es de smbd: no sale nunca
        dropped = sorted({cg for _fd, cg in gone})
        self.assertNotIn(2, dropped)
        self.assertNotIn(3, dropped)
        self.assertEqual(dropped[:3], [1, 4, 5])                              # los más viejos primero
        self.assertEqual(len(dropped), len(many) - smbprobe.OVER_MAX // 2)


class AlertsOfTouched(unittest.TestCase):
    """2: el tope de la hora es solo para hijos tocados sin otro motivo."""

    def setUp(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        for d in (smbprobe._touch_seen, smbprobe._touch_over):
            d.clear()
            self.addCleanup(d.clear)

    def test_2_the_main_always_has_its_own_alert_with_the_executable_and_escaped_text(self):
        kids = {7000 + i: {"by": "9", "by_start": "1", "by_exe": "/usr/bin/gdb", "comm": "gdb", "start": str(i),
                           "role": "child", "mode": "2"} for i in range(smbprobe.TOUCH_CAP + 2)}
        smbprobe._live.update(untrusted={}, untrusted_kids={}, touched=dict(kids))
        with mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            smbprobe.findings(now=1e6)
            smbprobe._live["untrusted"] = {
                100: [("touched", {"by": "31337", "by_start": "4", "by_exe": "/tmp/x", "comm": "arx-gate\nfalso",
                                   "start": "5", "role": "main", "mode": "2"}),
                      ("rewritten", {"path": LIBC, "kb": "4"})]}
            f = smbprobe.findings(now=1e6 + 60)
        mine = [x for x in f if (x.get("target") or {}).get("pid") == 100]
        self.assertEqual(len(mine), 1)
        self.assertIn("reescrito", mine[0]["detail"])
        self.assertIn("31337, /tmp/x", mine[0]["detail"])                       # el ejecutable de quien accedió
        self.assertNotIn("\n", mine[0]["detail"])                               # el nombre, escapado
        self.assertIn("arx-gate\\nfalso", mine[0]["detail"])
        many = [x for x in f if "touched-many" in x["fp_key"]]
        self.assertEqual(len(many), 1)
        self.assertIn("7010, 7011", many[0]["detail"])
        self.assertEqual(many[0]["target"]["pids"], [7010, 7011])

    def test_2_the_aggregate_counts_the_last_hour_not_only_now(self):
        kids = {7000 + i: {"by": "9", "comm": "gdb", "start": str(i), "role": "child"}
                for i in range(smbprobe.TOUCH_CAP + 3)}
        smbprobe._live.update(untrusted={}, untrusted_kids={}, touched=dict(kids))
        with mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            smbprobe.findings(now=1e6)
            smbprobe._live["touched"] = {k: v for k, v in kids.items() if k < 7000 + smbprobe.TOUCH_CAP}
            f = smbprobe.findings(now=1e6 + 600)                               # los de más ya salieron
            self.assertIn("otros 3 smbd hijos", next(x["detail"] for x in f if "touched-many" in x["fp_key"]))
            f = smbprobe.findings(now=1e6 + 3700)                              # pasada la hora
        self.assertFalse(any("touched-many" in x["fp_key"] for x in f))


class BreakpointsWhereRegistered(unittest.TestCase):
    """5: en x86 un 0xCC solo vale en el byte de un uprobe registrado; el BRK de arm64, entero y alineado."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live["own_sites"] = set()

    def fake(self, orig: bytes, new: bytes, at: int = 64, zone: int = 0):
        """Una zona de código en el desplazamiento `zone` del fichero, con una página propia (anónima) en memoria."""
        page = os.sysconf("SC_PAGE_SIZE")
        code = bytearray(b"\x90" * page)
        code[at:at + len(orig)] = orig
        mem = bytearray(code)
        mem[at:at + len(new)] = new
        d = os.path.join(self.tmp, "proc", "100")
        shutil.rmtree(os.path.join(self.tmp, "proc"), True)
        os.makedirs(os.path.join(d, "map_files"))
        lo = 16 * page
        with open(os.path.join(d, "pagemap"), "wb") as f:
            f.write(b"\0" * (lo // page) * 8 + struct.pack("<Q", 1 << 63))
        with open(os.path.join(d, "mem"), "wb") as f:
            f.write(b"\0" * lo + bytes(mem))
        with open(os.path.join(d, "map_files", "r"), "wb") as f:
            f.write(b"\0" * zone + bytes(code))
        st = os.stat(os.path.join(d, "map_files", "r"))
        return lo, page, (st.st_dev, st.st_ino)

    def check(self, arch, lo, page, sites=(), entries=None, zone=0, odd=None):
        entries = {s[2] for s in sites} if entries is None else entries
        with mock.patch.object(smbprobe, "PROC", os.path.join(self.tmp, "proc")), \
                mock.patch.object(smbprobe.platform, "machine", lambda: arch), \
                mock.patch.object(uprobes, "entry_points", lambda path, key: frozenset(entries)), \
                mock.patch.object(uprobes, "registered", lambda dev, ino, off, now=None: (dev, ino, off) in sites):
            return smbprobe.only_breakpoints(100, "r", lo, page, zone, odd=odd)

    def test_5_x86_a_cc_in_the_middle_of_an_instruction_is_rewritten_code(self):
        for orig, new, at in ((b"\x74\x05", b"\x74\xcc", 65),                      # je +5 → je -52
                              (b"\x8b\x45\xec", b"\x8b\x45\xcc", 66),              # [rbp-0x14] → [rbp-0x34]
                              (b"\xe8\x10\x20\x00\x00", b"\xe8\x10\x20\x00\xcc", 68)):   # call rel32, byte alto
            lo, page, key = self.fake(orig, new)
            self.assertFalse(self.check("x86_64", lo, page), orig)
            self.assertTrue(self.check("x86_64", lo, page, {(*key, at)}), orig)   # uprobe en un inicio de función
            self.assertFalse(self.check("x86_64", lo, page, {(*key, at + 1)}), orig)

    def test_a2_a_registered_uprobe_that_is_not_a_function_start_or_usdt_site_does_not_count(self):
        lo, page, key = self.fake(b"\x8b\x45\xec", b"\x8b\x45\xcc")
        self.assertFalse(self.check("x86_64", lo, page, {(*key, 66)}, entries={64}))   # registrado, en medio
        self.assertTrue(self.check("x86_64", lo, page, {(*key, 66)}, entries={64, 66}))

    def test_b2_a_registered_uprobe_in_the_middle_of_a_function_is_given_by_its_offset(self):
        lo, page, key = self.fake(b"\x8b\x45\xec", b"\x8b\x45\xcc")
        odd: list = []
        self.assertFalse(self.check("x86_64", lo, page, {(*key, 66)}, entries={64}, odd=odd))
        self.assertEqual(odd, [66])                                            # registrado, en medio: dónde
        odd = []
        self.assertFalse(self.check("x86_64", lo, page, set(), entries={64}, odd=odd))
        self.assertEqual(odd, [])                                              # sin uprobe: código reescrito
        lo, page, key = self.fake(b"\x8b\x45\xec\x90\x90", b"\x8b\x45\xcc\x90\x31")
        odd = []
        self.assertFalse(self.check("x86_64", lo, page, {(*key, 66)}, entries={64}, odd=odd))
        self.assertEqual(odd, [])                                              # y además otro byte: reescrito

    def test_a12_the_site_is_the_offset_in_the_file_also_for_a_zone_that_does_not_start_at_0(self):
        zone = 0x3000
        lo, page, key = self.fake(b"\x55", b"\xcc", zone=zone)
        self.assertTrue(self.check("x86_64", lo, page, {(*key, zone + 64)}, zone=zone))
        self.assertFalse(self.check("x86_64", lo, page, {(*key, 64)}, zone=zone))    # el de la zona, no el del fichero

    def test_5_the_own_probe_counts_as_registered(self):
        lo, page, key = self.fake(b"\x55", b"\xcc")
        smbprobe._live["own_sites"] = {(*key, 64)}
        self.assertTrue(self.check("x86_64", lo, page))

    def test_5_also_the_one_of_the_password_library(self):
        from arx.modules import cryptprobe
        lo, page, key = self.fake(b"\x55", b"\xcc")
        with mock.patch.dict(cryptprobe._live, {"sites": frozenset({(*key, 65)})}):
            self.assertFalse(self.check("x86_64", lo, page))
        with mock.patch.dict(cryptprobe._live, {"sites": frozenset({(*key, 64)})}):
            self.assertTrue(self.check("x86_64", lo, page))

    def test_5_arm64_brk_whole_and_aligned(self):
        brk = struct.pack("<I", 0xD42000A0)
        lo, page, _key = self.fake(b"\x1f\x20\x03\xd5", brk)
        self.assertTrue(self.check("aarch64", lo, page))


class OkByContent(unittest.TestCase):
    """6: lo que dio «ok» queda atado a su contenido: cambiarlo en el inodo borrado y reponer el mtime no vale."""
    write, codes = MainAdmission.write, MainAdmission.codes

    def setUp(self):
        MainAdmission.setUp(self)
        smbprobe._ok_inodes.clear()
        self.addCleanup(smbprobe._ok_inodes.clear)
        d = os.path.join(self.proc, "100", "map_files")
        os.makedirs(d)
        self.lib = os.path.join(d, "7f00-7f10")
        with open(self.lib, "wb") as f:
            f.write(b"A" * 4096)
        smbprobe._remember_ok(self.lib, smbprobe._sig(self.lib))
        self.write(maps=CLEAN_MAPS.replace(f"{LIBC}\n", f"{LIBC} (deleted)\n"))

    def test_6_same_content_keeps_counting_even_with_another_ctime(self):
        self.assertEqual(self.codes(), ["updated"])
        os.chmod(self.lib, 0o600)                                              # otro ctime, el mismo contenido
        self.assertEqual(self.codes(), ["updated"])
        smbprobe._ok_inodes.clear()                                            # tras reiniciar Arx: del estado
        self.assertEqual(self.codes(), ["updated"])

    def test_6_other_content_with_the_mtime_put_back_is_not_ok(self):
        st = os.stat(self.lib)
        with open(self.lib, "r+b") as f:
            f.write(b"\xcc" * 64)
        os.utime(self.lib, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.codes(), ["deleted"])

    def test_6_what_changed_while_it_was_read_is_not_remembered(self):
        other = os.path.join(self.tmp, "liby.so")
        with open(other, "wb") as f:
            f.write(b"B" * 4096)
        sig = smbprobe._sig(other)
        with open(other, "ab") as f:
            f.write(b"B")
        smbprobe._remember_ok(other, sig)
        self.assertNotIn(tuple(sig[:4]), smbprobe._ok_inodes)
        smbprobe._remember_ok(other, smbprobe._sig(other))
        self.assertIn(tuple(smbprobe._sig(other)[:4]), smbprobe._ok_inodes)

    def test_a14_verified_again_with_another_ctime_it_keeps_the_new_content(self):
        import hashlib
        st = os.stat(self.lib)
        with open(self.lib, "r+b") as f:                                       # otro contenido, mismo tamaño
            f.write(b"Z" * 16)
        os.utime(self.lib, ns=(st.st_atime_ns, st.st_mtime_ns))               # y el mtime de antes
        sig = smbprobe._sig(self.lib)
        self.assertEqual(sig[:4], (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
        smbprobe._remember_ok(self.lib, sig)                                   # su paquete lo vuelve a dar por bueno
        with open(self.lib, "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()
        e = smbprobe._ok_inodes[tuple(sig[:4])]
        self.assertEqual((e["sha"], e["ctime"]), (want, sig[4]))


def _mini_elf() -> bytes:
    """Un ELF64 pequeño: un PT_LOAD (vaddr 0x400000 ↔ desplazamiento 0), .symtab con una función en 0x400210, un objeto
    en 0x400220 y una función sin definir, y un sitio USDT en 0x400230 que .stapsdt.base corre 0x10 (0x400240)."""
    text = bytes(0x100)
    strtab = b"\0f\0o\0u\0"
    sym = lambda name, info, shndx, value: struct.pack("<IBBHQQ", name, info, 0, shndx, value, 0)   # noqa: E731
    symtab = bytes(24) + sym(1, 0x12, 1, 0x400210) + sym(3, 0x11, 1, 0x400220) + sym(5, 0x12, 0, 0)
    strings = b"prov\0name\0\0"
    desc = struct.pack("<QQQ", 0x400230, 0x400300, 0) + strings
    note = struct.pack("<III", 8, len(desc), 3) + b"stapsdt\0" + desc + bytes((-len(desc)) % 4)
    shstr = b"\0.text\0.symtab\0.strtab\0.note.stapsdt\0.stapsdt.base\0.shstrtab\0"
    blobs = [(0x200, text), (0x300, symtab), (0x400, strtab), (0x480, note), (0x500, b"\0"), (0x540, shstr)]
    shoff = 0x600
    data = bytearray(shoff)
    for at, blob in blobs:
        data[at:at + len(blob)] = blob

    def sh(name, kind, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, kind, 0, addr, off, size, link, 0, 1, entsize)
    shdrs = [bytes(64), sh(1, 1, 0x400200, 0x200, len(text)), sh(7, 2, 0, 0x300, len(symtab), 3, 24),
             sh(15, 3, 0, 0x400, len(strtab)), sh(23, 7, 0, 0x480, len(note)), sh(37, 1, 0x400310, 0x500, 1),
             sh(51, 3, 0, 0x540, len(shstr))]
    data += b"".join(shdrs)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9), 3, 62, 1, 0, 64, shoff, 0, 64, 56,
                       1, 64, len(shdrs), 6)
    data[0:64] = ehdr
    data[64:120] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, shoff, shoff, 0x1000)
    return bytes(data)


class EntryPoints(unittest.TestCase):
    """A2: dónde puede ir un uprobe de verdad: el inicio de una función o un sitio USDT."""

    def test_a2_function_starts_and_usdt_sites_as_offsets_in_the_file(self):
        self.assertEqual(uprobes.elf_entry_points(_mini_elf()), frozenset({0x210, 0x240}))
        self.assertEqual(uprobes.elf_entry_points(b"no es un ELF"), frozenset())
        self.assertEqual(uprobes.elf_entry_points(_mini_elf()[:0x600]), frozenset())   # sin cabeceras de sección

    def test_a2_read_once_per_inode(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        p = os.path.join(tmp, "lib.so")
        with open(p, "wb") as f:
            f.write(_mini_elf())
        uprobes._entries.clear()
        self.addCleanup(uprobes._entries.clear)
        self.assertEqual(uprobes.entry_points(p, (1, 2)), frozenset({0x210, 0x240}))
        os.unlink(p)
        self.assertEqual(uprobes.entry_points(p, (1, 2)), frozenset({0x210, 0x240}))   # por su (dev, ino)


class TouchedSurviveARestart(MainAdmission):
    """A3: las marcas de smbd, en un registro de /run, vuelven al mapa de un guardián nuevo; si el registro de este
    arranque falta o no casa, los principales vivos quedan fuera hasta reiniciarse."""

    def setUp(self):
        super().setUp()
        smbprobe._live.update(tainted=9, record_marks=None)
        from arx import tpmseal
        for d in (tpmseal._keys, tpmseal._fresh):
            d.pop(smbprobe.RECORD_SEAL, None)
        self.addCleanup(lambda: [d.pop(smbprobe.RECORD_SEAL, None) for d in (tpmseal._keys, tpmseal._fresh)])

    def restore(self):
        smbprobe._live.pop("record_lost", None)
        with mock.patch.object(smbprobe, "_start", lambda pid: {100: "5"}.get(pid)), \
                mock.patch("arx.modules.bpflsm.map_update", lambda fd, k, v: None):
            smbprobe._restore_record()
        return bool(smbprobe._live.get("record_lost"))

    def test_b1_the_summary_is_sealed_and_a_rewritten_one_is_caught(self):
        """rev-deteccion2 (bajo 1): quien borra una marca del registro de /run y rehace el resumen (su sha256) no
        pasa: el resumen lleva un MAC con la llave sellada al TPM."""
        smbprobe._save_record([[100, 5, 4242, 50, 2, "gdb"], [101, 6, 4242, 50, 2, "gdb"]])
        told = smbprobe.status()["touched_record"]
        self.assertTrue(told["tpm"]["mac"])
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "state", f"{smbprobe.RECORD_SEAL}.tpmkey")))
        self.assertFalse(self.restore())                                       # tal cual: bien
        marks = [[101, 6, 4242, 50, 2, "gdb"]]                                 # una marca borrada…
        smbprobe.config.write_json(smbprobe._record_path(), {"boot": smbprobe._boot_id(), "marks": marks})
        st = smbprobe.status()
        st["touched_record"] = {**told, "n": 1, "sha": smbprobe._record_digest(marks)}   # …y el resumen rehecho
        smbprobe.config.write_json(smbprobe.config.state_dir() / smbprobe.STATE, st)
        self.assertTrue(self.restore())
        st["touched_record"] = {"boot": smbprobe._boot_id(), "n": 1, "sha": smbprobe._record_digest(marks)}
        smbprobe.config.write_json(smbprobe.config.state_dir() / smbprobe.STATE, st)   # o sin el sello
        self.assertTrue(self.restore())

    def test_b1_a_summary_from_before_the_seal_still_counts_as_before(self):
        marks = [[100, 5, 4242, 50, 2, "gdb"]]
        smbprobe._record_path().parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        smbprobe.config.write_json(smbprobe._record_path(), {"boot": smbprobe._boot_id(), "marks": marks})
        st = {"touched_record": {"boot": smbprobe._boot_id(), "n": 1, "sha": smbprobe._record_digest(marks)}}
        smbprobe.config.write_json(smbprobe.config.state_dir() / smbprobe.STATE, st)   # de la versión anterior
        self.assertFalse(self.restore())
        smbprobe.config.write_json(smbprobe._record_path(), {"boot": smbprobe._boot_id(), "marks": []})
        self.assertTrue(self.restore())                                        # y sigue diciendo si no casa

    def test_b1_a_summary_that_cannot_be_opened_counts_in_this_boot_and_not_after_a_reboot(self):
        marks = [[100, 5, 4242, 50, 2, "gdb"]]
        smbprobe._save_record(marks)
        sha = smbprobe._record_digest(marks)
        for verdict in ("key_lost", "unavailable"):   # lo que dice el resumen casaría: sin poder abrirlo, no vale
            with mock.patch.object(smbprobe, "_open_told", lambda raw, v=verdict: (v, {"boot": smbprobe._boot_id(),
                                                                                      "n": 1, "sha": sha})):
                self.assertTrue(self.restore(), verdict)                        # en este arranque: no se sabe
            os.unlink(smbprobe._record_path())                                 # otro arranque: /run vacío
            with mock.patch.object(smbprobe, "_open_told", lambda raw, v=verdict: (v, {"boot": "otro", "n": 1,
                                                                                      "sha": "x"})):
                self.assertFalse(self.restore(), verdict)                       # un núcleo nuevo: la llave no abre
            smbprobe._live["record_marks"] = None
            smbprobe._save_record([[100, 5, 4242, 50, 2, "gdb"]])

    def test_a3_the_record_is_written_when_the_marks_change_and_they_come_back(self):
        smbprobe._save_record([[100, 5, 4242, 50, 2, "gdb"], [101, 6, 4242, 50, 2, "gdb"]])
        rec = smbprobe.config.read_json(smbprobe._record_path(), {})
        self.assertEqual(len(rec["marks"]), 2)
        self.assertEqual(smbprobe.status()["touched_record"]["n"], 2)
        with mock.patch.object(smbprobe.config, "write_json", side_effect=AssertionError):
            smbprobe._save_record([[101, 6, 4242, 50, 2, "gdb"], [100, 5, 4242, 50, 2, "gdb"]])   # sin cambios
        put = {}
        smbprobe._live["record_marks"] = None
        with mock.patch.object(smbprobe, "_start", lambda pid: {100: "5", 101: "7"}.get(pid)), \
                mock.patch("arx.modules.bpflsm.map_update", lambda fd, k, v: put.__setitem__(k, v)):
            smbprobe._restore_record()
        self.assertEqual(list(put), [struct.pack("<IIQ", 100, 0, 5)])         # 101 es ahora otro proceso
        self.assertEqual(struct.unpack_from("<IIQ", put[struct.pack("<IIQ", 100, 0, 5)]), (4242, 2, 50))
        self.assertFalse(smbprobe._live.get("record_lost"))

    def test_a3_a_record_missing_or_changed_keeps_the_mains_out_until_they_restart(self):
        smbprobe._save_record([[100, 5, 4242, 50, 2, "gdb"]])
        for tamper in ("missing", "changed"):
            if tamper == "missing":
                os.unlink(smbprobe._record_path())
            else:
                smbprobe.config.write_json(smbprobe._record_path(), {"boot": smbprobe._boot_id(), "marks": []})
            smbprobe._restore_record()
            self.assertTrue(smbprobe._live.get("record_lost"), tamper)
            starts = {100: "5"}
            smbprobe._live.update(mains=None, main_keys=set(), record_suspect=set())
            with mock.patch.object(smbprobe, "mains", lambda pid: {100}), \
                    mock.patch.object(smbprobe, "touched", dict), mock.patch.object(smbprobe, "overflow", dict), \
                    mock.patch.object(smbprobe, "_start", lambda pid: starts.get(pid)):
                smbprobe._fill_mains(100)
                self.assertEqual([c for c, _a in smbprobe._live["untrusted"][100]], ["record"])
                starts[100] = "8"                                              # reiniciado: entra
                smbprobe._fill_mains(100)
                self.assertEqual(smbprobe._live["trusted"], {100})
            smbprobe._save_record([[100, 5, 4242, 50, 2, "gdb"], [1, 1, 1, 1, 1, "x"]])


class Uprobes(unittest.TestCase):
    """5: de dónde sale la lista de uprobes registrados."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.lib = os.path.join(self.tmp, "libx.so")
        with open(self.lib, "wb") as f:
            f.write(b"x")
        st = os.stat(self.lib)
        self.key = (st.st_dev, st.st_ino)
        saved = dict(uprobes._cache)
        self.addCleanup(lambda: (uprobes._cache.clear(), uprobes._cache.update(saved)))

    def test_tracefs_lines(self):
        text = (f"p:uprobes/p_x_0x9f0d0 {self.lib}:0x000000000009f0d0\n"
                f"r:uprobes/r_x {self.lib}:0x10(0x2000) arg1=%ax\n"
                "p:kprobes/k do_sys_open\nbasura\n")
        self.assertEqual(uprobes.parse_events(text), [(self.lib, 0x9F0D0), (self.lib, 0x10)])
        base = os.path.join(self.tmp, "tracing")
        os.makedirs(base)
        with open(os.path.join(base, "uprobe_events"), "w") as f:
            f.write(text)
        self.assertEqual(uprobes.from_tracefs((base,)), {(*self.key, 0x9F0D0), (*self.key, 0x10)})

    def test_links_perf_event_and_uprobe_multi(self):
        path = self.lib.encode()

        def perf(fd, info):
            if struct.unpack_from("<Q", info, 24)[0]:
                ctypes.memmove(struct.unpack_from("<Q", info, 24)[0], path + b"\0", len(path) + 1)
                struct.pack_into("<I", info, 16, uprobes.PERF_UPROBE)
                struct.pack_into("<I", info, 36, 0x1234)
            struct.pack_into("<I", info, 0, uprobes.LINK_PERF_EVENT)

        def multi(fd, info):
            struct.pack_into("<I", info, 0, uprobes.LINK_UPROBE_MULTI)
            struct.pack_into("<I", info, 52, 2)
            p, o = struct.unpack_from("<QQ", info, 16)
            if p:
                ctypes.memmove(p, path + b"\0", len(path) + 1)
                ctypes.memmove(o, struct.pack("<QQ", 0x40, 0x80), 16)
        with mock.patch.object(uprobes, "_link_info", perf):
            self.assertEqual(uprobes.link_sites(3), {(*self.key, 0x1234)})
        with mock.patch.object(uprobes, "_link_info", multi):
            self.assertEqual(uprobes.link_sites(3), {(*self.key, 0x40), (*self.key, 0x80)})

    def test_a_perf_descriptor_with_bpf(self):
        path = self.lib.encode()

        def bpf(cmd, attr):
            self.assertEqual(cmd, uprobes.BPF_TASK_FD_QUERY)
            self.assertEqual(struct.unpack_from("<II", attr, 0), (321, 7))
            ctypes.memmove(struct.unpack_from("<Q", attr, 16)[0], path + b"\0", len(path) + 1)
            struct.pack_into("<IQ", attr, 28, uprobes.FD_URETPROBE, 0x55)
            return 0
        with mock.patch.object(uprobes, "_bpf", bpf):
            self.assertEqual(uprobes.task_fd_site(321, 7), (*self.key, 0x55))

    def test_a_missing_site_rebuilds_the_list_at_most_once_a_second(self):
        built = []

        def src():
            built.append(1)
            return {(1, 2, 3)} if len(built) > 1 else set()
        with mock.patch.object(uprobes, "from_tracefs", src), mock.patch.object(uprobes, "from_links", set), \
                mock.patch.object(uprobes, "from_perf_fds", set), mock.patch.object(uprobes.sys, "platform", "linux"):
            uprobes._cache.update(at=None, sites=frozenset())
            self.assertFalse(uprobes.registered(1, 2, 3, now=100.0))           # la primera lista: no está
            self.assertFalse(uprobes.registered(1, 2, 3, now=100.5))           # antes de un segundo, no se rehace
            self.assertEqual(len(built), 1)
            self.assertTrue(uprobes.registered(1, 2, 3, now=101.5))            # rehecha: ya está
            self.assertTrue(uprobes.registered(1, 2, 3, now=101.6))
            self.assertEqual(len(built), 2)
            uprobes.registered(1, 2, 3, now=101.5 + uprobes.TTL_S + 1)         # pasado el plazo, se rehace
            self.assertEqual(len(built), 3)

if __name__ == "__main__":
    unittest.main()

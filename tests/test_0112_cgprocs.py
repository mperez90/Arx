"""0.1.2 · cgprocs (a): un proceso de Arx que alguien saca de su cgroup vuelve en el acto.

  · el programa de cgroup_attach_task deja en el ringbuf a quien se movió (si es de los vigilados: guardián, gate,
    vigía), quién lo movió y cuándo; lo demás, nada;
  · el registro va al ringbuf urgente del proceso (bpfring), con su tipo;
  · lo movido vuelve a su unidad (solo un proceso de Arx comprobado, solo a su unidad), y se dice quién lo movió y lo
    que tardó; quien insiste no abre una carrera y se le trata como a quien ataca la autoprotección;
  · lo que se ve fuera en el repaso (un suceso que no llegó) vuelve igual.
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import shutil  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
from test_0112_setlinks import ByteVM  # noqa: E402

from arx import cgroupfs  # noqa: E402
from arx.modules import bpflsm, bpfring, cgmoves, gate, selfprotect  # noqa: E402

OFF = {"tgid": 0x4C0, "pid": 0x4BC}
MAPS = {"watch": 3, "ring": 4, "lost": 5}
GATE, GUARD, ROOTSH = 700, 500, 4242


class VM(ByteVM):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.out: list[bytes] = []

    def helper(self, n, r):
        if n == bpflsm.HELPER_KTIME:
            return 123_000_000
        if n == bpfring.HELPER_RINGBUF_OUTPUT:
            self.out.append(bytes(self.mem.get(r[2] + i, 0) for i in range(r[3])))
            return 0
        if n == bpflsm.HELPER_COMM:
            for i, c in enumerate(b"bash".ljust(16, b"\0")):
                self.mem[r[1] + i] = c
            return 0
        return super().helper(n, r)


class TheProgram(unittest.TestCase):
    def run_with(self, moved, watched):
        tables = {"watch": {struct.pack("<I", p): struct.pack("<I", role) for p, role in watched.items()}}
        vm = VM(MAPS, tables, {"watch": 4, "ring": 4, "lost": 4}, ROOTSH)
        task, ctx = 0x6000, 0x1000
        vm.put(ctx + 16, 8, task)
        vm.put(task + OFF["tgid"], 4, moved)
        vm.put(task + OFF["pid"], 4, moved + 1)
        self.assertEqual(vm.run(cgmoves.attach_program(OFF, MAPS["watch"], MAPS["ring"], MAPS["lost"]), ctx), "allow")
        return [cgmoves.parse(x) for x in vm.out]

    def test_a_watched_one_goes_to_the_ring_with_who_moved_it(self):
        (ev,) = self.run_with(GATE, {GATE: bpflsm.ROLE_GATE, GUARD: bpflsm.ROLE_GUARD})
        self.assertEqual((ev["pid"], ev["role"], ev["by"], ev["tid"], ev["at_ns"], ev["comm"]),
                         (GATE, bpflsm.ROLE_GATE, ROOTSH, GATE + 1, 123_000_000, "bash"))

    def test_nothing_else(self):
        self.assertEqual(self.run_with(ROOTSH, {GATE: bpflsm.ROLE_GATE}), [])
        self.assertEqual(self.run_with(GATE, {GATE: bpflsm.ROLE_CHILD}), [])     # lo que lanza Arx, no


CG_OFF = {"f_mode": 0x10, "f_inode": 0x20, "i_sb": 0x28, "i_ino": 0x40, "s_magic": 0x60, "s_dev": 0x10,
          "tgid": 0x4C0, "real_parent": 0x4D0, "mm": 0x500, "exe_file": 0x30}
CG_MAPS = {"protect": 3, "state": 4, "tries": 5, "files": 6, "sdexes": 7}
CG_KEYS = {"protect": 4, "state": 4, "tries": 4, "files": 8, "sdexes": 16}
PROCS_INO, SYSTEMD_INO, BASH_INO, DEV = 9001, 333, 444, 0x00800001


class VMTask(VM):
    """Con la tarea actual (bpf_get_current_task_btf) y las instrucciones de la cola común que ByteVM no lleva."""

    def helper(self, n, r):
        if n == bpflsm.HELPER_CURRENT_TASK_BTF:
            return self.task[0]
        return super().helper(n, r)

    def run(self, code: bytes, ctx: int) -> str:
        M64 = self.M64
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(5000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if op in (0x2D, 0x5D, 0x1D):
                if {0x2D: r[dst] > r[src], 0x5D: r[dst] != r[src], 0x1D: r[dst] == r[src]}[op]:
                    pc += off
            elif op == 0x57:
                r[dst] &= imm & M64
            elif op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = imm & M64
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & M64
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x67:
                r[dst] = (r[dst] << imm) & M64
            elif op == 0x4F:
                r[dst] |= r[src]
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


class WhoWritesProcs(unittest.TestCase):
    """cgprocs (b): cgroup.procs de un cgroup de Arx, abierto para escribir."""

    def run_as(self, tgid, parent=None, exe=BASH_INO, role=bpflsm.ROLE_PROCS, arx_role=None):
        tables = {"files": {struct.pack("<Q", PROCS_INO): struct.pack("<I", role)},
                  "sdexes": {struct.pack("<QII", SYSTEMD_INO, DEV, 0): struct.pack("<I", 1)},
                  "protect": ({struct.pack("<I", tgid): struct.pack("<I", arx_role)} if arx_role else {}),
                  "state": {struct.pack("<I", 0): struct.pack("<QQQ", 0, 0, 0)}}
        task, ptask, mm, exef, exei, sb2 = 0x6000, 0x7000, 0x8000, 0x8100, 0x8200, 0x8300
        vm = VMTask(CG_MAPS, tables, CG_KEYS, tgid, task=[task])
        ctx, file, inode, sb = 0x1000, 0x2000, 0x3000, 0x4000
        vm.put(ctx, 8, file)
        vm.put(file + CG_OFF["f_mode"], 4, bpflsm.FMODE_WRITE)
        vm.put(file + CG_OFF["f_inode"], 8, inode)
        vm.put(inode + CG_OFF["i_sb"], 8, sb)
        vm.put(inode + CG_OFF["i_ino"], 8, PROCS_INO)
        vm.put(sb + CG_OFF["s_magic"], 8, bpflsm.CGROUP2_MAGIC)
        vm.put(task + CG_OFF["tgid"], 4, tgid)
        vm.put(task + CG_OFF["real_parent"], 8, ptask if parent is not None else 0)
        vm.put(ptask + CG_OFF["tgid"], 4, parent or 0)
        vm.put(task + CG_OFF["mm"], 8, mm)
        vm.put(mm + CG_OFF["exe_file"], 8, exef)
        vm.put(exef + CG_OFF["f_inode"], 8, exei)
        vm.put(exei + CG_OFF["i_ino"], 8, exe)
        vm.put(exei + CG_OFF["i_sb"], 8, sb2)
        vm.put(sb2 + CG_OFF["s_dev"], 4, DEV)
        code = bpflsm.cgfile_program(CG_OFF, CG_MAPS["protect"], CG_MAPS["state"], CG_MAPS["tries"],
                                     CG_MAPS["files"], CG_MAPS["sdexes"])
        return vm.run(code, ctx)

    def test_pid1_and_its_systemd_child_and_arx(self):
        self.assertEqual(self.run_as(1), "allow")
        self.assertEqual(self.run_as(4100, parent=1, exe=SYSTEMD_INO), "allow")      # se mete él antes del exec
        self.assertEqual(self.run_as(GUARD, parent=1, arx_role=bpflsm.ROLE_GUARD), "allow")
        self.assertEqual(self.run_as(GATE, parent=1, arx_role=bpflsm.ROLE_GATE), "allow")

    def test_nobody_else(self):
        self.assertEqual(self.run_as(ROOTSH, parent=900), "deny")                     # un shell de root
        self.assertEqual(self.run_as(ROOTSH, parent=1), "deny")                       # hijo de PID 1, otro programa
        self.assertEqual(self.run_as(ROOTSH, parent=900, exe=SYSTEMD_INO), "deny")    # systemd, no lanzado por PID 1
        self.assertEqual(self.run_as(ROOTSH, parent=1, exe=SYSTEMD_INO + 1), "deny")
        self.assertEqual(self.run_as(5555, parent=GUARD, arx_role=bpflsm.ROLE_CHILD), "deny")   # lo que lanza Arx

    def test_the_other_control_files_as_before(self):
        # cgroup.freeze de una unidad (su rol): el hijo de systemd no pasa por esto
        self.assertEqual(self.run_as(4100, parent=1, exe=SYSTEMD_INO, role=bpflsm.ROLE_GUARD), "deny")
        self.assertEqual(self.run_as(GATE, parent=1, arx_role=bpflsm.ROLE_GATE, role=bpflsm.ROLE_GUARD), "allow")


class _Units(unittest.TestCase):
    def setUp(self):
        self.cg = {GATE: "/arx.slice/arx-gate.service", GUARD: "/arx.slice/arx.service"}
        p = mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: self.cg.get(pid))
        p.start()
        self.addCleanup(p.stop)
        # el de su unidad, el que systemd tiene para ella (en marcha)
        for name, fn in (("_comm", lambda pid: "bash"), ("_exe", lambda pid: "/usr/bin/bash"),
                         ("in_unit_cgroup", lambda cg, unit, unsure=False: cg == f"/arx.slice/{unit}")):
            p = mock.patch.object(selfprotect, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def ev(self, pid=GATE, role=bpflsm.ROLE_GATE, by=ROOTSH):
        return {"pid": pid, "role": role, "by": by, "comm": "bash", "at_ns": cgmoves.now_ns() - 3_000_000}


class ItGoesBack(_Units):
    def test_back_to_its_unit_and_said_with_who_and_how_long(self):
        self.cg[GATE] = "/evil"
        moved = []

        def mover(pid, unit):
            moved.append((pid, unit))
            self.cg[pid] = f"/arx.slice/{unit}"
            return None
        got = selfprotect.cg_moved_back(self.ev(), mover, cgmoves.Insist())
        self.assertEqual(moved, [(GATE, "arx-gate.service")])
        self.assertTrue(got["back"])
        self.assertGreaterEqual(got["ms"], 3.0)
        (f,) = selfprotect.findings([got])
        self.assertEqual((f["sev"], f["kind"]), ("crit", "self_tamper"))
        self.assertIn("bash (pid 4242)", f["detail"])
        self.assertIn("/evil", f["detail"])
        self.assertNotIn("target", f)

    def test_already_in_its_unit_or_gone_says_nothing(self):
        self.assertIsNone(selfprotect.cg_moved_back(self.ev(), lambda *a: self.fail("no se mueve"), cgmoves.Insist()))
        self.assertIsNone(selfprotect.cg_moved_back(self.ev(pid=999), lambda *a: self.fail("no"), cgmoves.Insist()))
        self.assertIsNone(selfprotect.cg_moved_back(self.ev(role=bpflsm.ROLE_CHILD), None, cgmoves.Insist()))

    def test_one_that_insists_is_answered_and_there_is_no_race(self):
        self.cg[GATE] = "/evil"
        calls = []
        ins = cgmoves.Insist()
        got = [selfprotect.cg_moved_back(self.ev(), lambda pid, unit: calls.append(pid), ins)
               for _ in range(cgmoves.INSIST_N + 2)]
        self.assertEqual([g["insist"] for g in got], [False] * (cgmoves.INSIST_N - 1) + [True] * 3)
        self.assertEqual(len(calls), cgmoves.INSIST_N)               # con insistencia, una vuelta por segundo
        f = selfprotect.findings([got[-3]])[0]
        self.assertEqual(f["target"]["pid"], ROOTSH)

    def test_what_insistence_held_back_returns_without_another_event(self):
        self.cg[GATE] = "/evil"
        calls = []
        ins = cgmoves.Insist()

        def mover(pid, unit):
            calls.append(pid)
            return None
        with mock.patch.object(cgmoves, "BACK_EVERY_S", 0.05):
            for _ in range(cgmoves.INSIST_N + 1):
                selfprotect.cg_moved_back(self.ev(), mover, ins)
            n = len(calls)
            import time as _t
            _t.sleep(0.3)
        self.assertEqual(len(calls), n + 1)                           # la aplazada, sola

    def test_without_a_mover_or_when_it_fails(self):
        self.cg[GATE] = "/evil"
        got = selfprotect.cg_moved_back(self.ev(), None, cgmoves.Insist())
        self.assertFalse(got["back"])
        got = selfprotect.cg_moved_back(self.ev(), lambda pid, unit: "EPERM", cgmoves.Insist())
        self.assertEqual(got["why"], "EPERM")
        self.assertIn("no pudo devolverlo", selfprotect.findings([got])[0]["detail"])

    def test_seen_in_the_round_without_the_event(self):
        self.cg[GATE] = "/evil"
        got = selfprotect.cg_moved_back({"role": bpflsm.ROLE_GATE, "pid": GATE, "by": 0, "at_ns": 0},
                                        lambda pid, unit: None, selfprotect._NoInsist())
        f = selfprotect.findings([{**got, "missed": True}])[0]
        self.assertIn("estaba fuera de su cgroup", f["detail"])
        self.assertIsNone(got["ms"])


class OnlyArxAndOnlyToItsUnit(_Units):
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for u in gate.ARX_UNITS_MOVED + ("other.service",):
            os.makedirs(os.path.join(self.d, "arx.slice", u))
            open(os.path.join(self.d, "arx.slice", u, "cgroup.procs"), "w").close()
        with mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            root = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(root.close)
        self.procs = cgroupfs.ProcsFiles(root, [f"arx.slice/{u}" for u in gate.ARX_UNITS_MOVED])
        p = mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1)
        p.start()
        self.addCleanup(p.stop)

    def written(self, unit):
        with open(os.path.join(self.d, "arx.slice", unit, "cgroup.procs")) as f:
            return f.read()

    def test_the_procs_files_only_of_arx_units_and_only_a_pid(self):
        self.procs.move("arx.slice/arx.service", GUARD)
        self.assertEqual(self.written("arx.service"), str(GUARD))
        for rel, pid in (("arx.slice/other.service", GUARD), ("arx.slice", GUARD), ("arx.slice/arx.service", 1),
                         ("arx.slice/arx.service", True), ("arx.slice/arx.service", "500")):
            with self.assertRaises(PermissionError):
                self.procs.move(rel, pid)

    def test_the_gate_only_moves_a_checked_arx_process(self):
        known = {(GUARD, 77)}
        with mock.patch.dict(gate._limit_files, {"procs": self.procs}), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 77)), \
                mock.patch.object(selfprotect, "known_identity", lambda: known), \
                mock.patch.object(selfprotect, "CGROUP", os.path.join(self.d, "arx.slice")), \
                mock.patch.object(selfprotect, "CGROUP_ROOT", self.d):
            self.assertIsNone(gate.move_arx_back(GUARD, "arx.service"))
            self.assertEqual(gate.move_arx_back(ROOTSH, "arx.service"), "not a checked Arx process")
            self.assertEqual(gate.move_arx_back(GUARD, "other.service"), "not an Arx unit")
        self.assertEqual(self.written("arx.service"), str(GUARD))
        with mock.patch.dict(gate._limit_files, {"procs": None, "why": "sin copia"}):
            self.assertEqual(gate.move_arx_back(GUARD, "arx.service"), "sin copia")


class TheGuardsSide(_Units):
    def test_it_watches_the_checked_mains_and_puts_back_one_that_is_out(self):
        self.cg[GATE] = "/evil"
        g = selfprotect._guard_cgmv
        watched = []
        moves = SimpleNamespace(watch=lambda procs: watched.append(dict(procs)))
        saved = dict(g)
        self.addCleanup(g.update, saved)
        g.update(moves=moves, why=None, events=[], insist=cgmoves.Insist(), procs=object())
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: {"arx-gate.service": GATE}.get(unit)), \
                mock.patch.object(selfprotect, "is_arx", lambda pid: pid == GATE), \
                mock.patch.object(selfprotect, "_guard_move_back", lambda pid, unit: None):
            got = selfprotect.guard_cgmoves()
        self.assertEqual(watched, [{GATE: bpflsm.ROLE_GATE}])
        self.assertEqual([(e["action"], e["back"], e["missed"]) for e in got], [("self_cgroup_moved", True, True)])

    def test_the_guard_moves_the_one_it_checked_without_asking_systemd(self):
        saved = dict(selfprotect._guard_cgmv)
        self.addCleanup(selfprotect._guard_cgmv.update, saved)
        moved = []
        selfprotect._guard_cgmv.update(procs=SimpleNamespace(move=lambda rel, pid: moved.append(pid)),
                                       checked={GATE: ("arx-gate.service", 77)})
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 77)), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: self.fail("sin D-Bus en el suceso")):
            self.assertIsNone(selfprotect._guard_move_back(GATE, "arx-gate.service"))
        self.assertEqual(moved, [GATE])
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 78)), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: None):
            self.assertEqual(selfprotect._guard_move_back(GATE, "arx-gate.service"), "not a checked Arx process")

    def test_the_guard_only_moves_the_checked_main(self):
        saved = dict(selfprotect._guard_cgmv)
        self.addCleanup(selfprotect._guard_cgmv.update, saved)
        moved = []
        selfprotect._guard_cgmv["procs"] = SimpleNamespace(move=lambda rel, pid: moved.append((rel, pid)))
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: GATE), \
                mock.patch.object(selfprotect, "is_arx", lambda pid: pid == GATE):
            self.assertIsNone(selfprotect._guard_move_back(GATE, "arx-gate.service"))
            self.assertEqual(selfprotect._guard_move_back(ROOTSH, "arx-gate.service"), "not a checked Arx process")
        self.assertEqual(moved, [("arx.slice/arx-gate.service", GATE)])


if __name__ == "__main__":
    unittest.main()

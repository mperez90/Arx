"""0.1.2 · pinroot: el conjunto fijado de los secretos guarda también dónde vive.

Un directorio con el prefijo de los conjuntos en bpffs ya no cuenta por tenerlo: sus programas, mientras el gate (o el
relevo) de un conjunto vive, solo dejan crear ese nombre a su gate registrado (en cualquier bpffs), y nadie monta
encima de lo fijado ni quita su directorio. Y antes de esperar a un conjunto que no es el suyo, o de creer el que le
pasan, el gate comprueba que es de Arx: sus programas por tag, gancho y mapas, y que el núcleo le niegue lo que niega a
quien no está registrado.
Corre con:  python3 scripts/run_tests.py
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm, hookargs, hookmode, selfprotect  # noqa: E402
from test_0112_setlinks import ByteVM  # noqa: E402

OFF = {"group_leader": 400, "start": 500, "map_id": 9, "i_ino": 64, "i_sb": 40, "s_dev": 16, "d_inode": 48,
       "s_magic": 24, "d_name": 32, "qstr_name": 8, "p_dentry": 8, "d_parent": 56, "pid": 80, "tgid": 84}
MAPS = {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8, "lead": 9, "gone": 10}
KEYS = {"who": 16, "ids": 4, "occupied": 4, "pins": 16, "tries": 4, "files": 16, "lead": 4, "gone": 16}
TMPFS_MAGIC = 0x01021994
SET = "/sys/fs/bpf/arx-sec-77"


class VM(ByteVM):
    """Lo de ByteVM y los saltos que usan estos programas (de 32 bits y entre registros)."""

    def run(self, code, ctx):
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
            if op in (0x56, 0x16):          # jne32 / jeq32: los 32 bits de abajo
                pc += 1
                if ((r[dst] & 0xFFFFFFFF) == (imm & 0xFFFFFFFF)) == (op == 0x16):
                    pc += off
                continue
            if op in (0x5D, 0x1D):          # jne / jeq entre registros
                pc += 1
                if (r[dst] == r[src]) == (op == 0x1D):
                    pc += off
                continue
            got = _step(self, insns, pc, r)
            if isinstance(got, str):
                return got
            pc = got
        raise AssertionError("no termina")


def _step(vm, insns, pc, r):
    """Una instrucción de ByteVM.run (la misma semántica), devuelve el pc siguiente o el resultado."""
    M64 = ByteVM.M64
    op, regs, off, imm = insns[pc]
    dst, src = regs & 0xF, regs >> 4
    pc += 1
    if op == 0xBF:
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
    elif op == 0x57:
        r[dst] &= imm & M64
    elif op == 0x37:
        r[dst] //= imm
    elif op in (0x79, 0x61):
        r[dst] = vm.get(r[src] + off, 8 if op == 0x79 else 4)
    elif op in (0x7B, 0x63):
        vm.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
    elif op in (0x7A, 0x62):
        vm.put(r[dst] + off, 8 if op == 0x7A else 4, imm & M64)
    elif op == 0xDB:
        vm.put(r[dst] + off, 8, vm.get(r[dst] + off, 8) + r[src])
    elif op == 0x18:
        r[dst] = ("map", imm)
        pc += 1
    elif op in (0x15, 0x55):
        if (r[dst] == (imm & M64)) == (op == 0x15):
            pc += off
    elif op == 0x05:
        pc += off
    elif op == 0x85:
        r[0] = vm.helper(imm, r)
    elif op == 0x95:
        v = r[0] - (1 << 64) if r[0] >= 1 << 63 else r[0]
        return "allow" if v == 0 else ("deny" if v == -bpflsm.EPERM else f"exit {v}")
    else:
        raise AssertionError(f"opcode {op:#x}")
    return pc


class _Kernel:
    """Un conjunto en el núcleo de mentira: su gate (registrado y en `lead`), el directorio y lo que hay en bpffs."""
    OUTSIDER, GATE, RELAY, TICKS, DEV = 6660, 7770, 7790, 4321, 9
    SETDIR, ROOTDIR, FILE = 1234, 1, 1240

    def tables(self, gate_alive=True, gate_registered=True, vacant=False, relay=False):
        gate = bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS)
        rel = bpflsm.who_key(self.RELAY, bpflsm.ROLE_RELAY, self.TICKS)
        t = {"who": {}, "lead": {struct.pack("<I", bpflsm.LEAD_GATE): gate}, "gone": {},
             "occupied": {} if vacant else {struct.pack("<I", 0): struct.pack("<I", bpflsm.SET_SCHEMA)},
             "pins": {bpflsm.file_key(self.DEV, self.SETDIR): struct.pack("<I", 1),
                      bpflsm.file_key(self.DEV, 0): struct.pack("<I", 1)}}
        if gate_registered:
            t["who"][gate] = struct.pack("<I", 1)
        if not gate_alive:
            t["gone"][gate] = struct.pack("<Q", 1)
        if relay:
            t["who"][rel] = struct.pack("<I", 1)
            t["lead"][struct.pack("<I", bpflsm.LEAD_RELAY)] = rel
        return t

    def vm(self, pid, tables, mark):
        task, leader = 0x6000, 0x7000
        vm = VM(MAPS, tables, KEYS, pid, deny_mark=mark, task=[task])
        vm.put(task + OFF["group_leader"], 8, leader)
        vm.put(leader + OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK)
        return vm


class ANameOfTheSetsInBpffs(_Kernel, unittest.TestCase):
    """inode_mkdir (y los demás que crean un nombre): con el prefijo y en bpffs, solo el gate registrado mientras viva el
    gate o el relevo del conjunto."""

    def make(self, pid, name=b"arx-sec-999", magic=bpflsm.BPF_FS_MAGIC, args=(0, 1), mark=bpflsm.ROOT_MARK, **kw):
        self.v = vm = self.vm(pid, self.tables(**kw), mark)
        ctx, sb, dir_inode, dentry, name_at = 0x1000, 0x4000, 0x20800, 0x30000, 0x50000
        vm.put(sb + OFF["s_magic"], 8, magic)
        vm.put(sb + OFF["s_dev"], 4, self.DEV)
        vm.put(dir_inode + OFF["i_ino"], 8, self.ROOTDIR)
        vm.put(dir_inode + OFF["i_sb"], 8, sb)
        vm.put(dentry + OFF["d_name"] + OFF["qstr_name"], 8, name_at)
        for i, c in enumerate(name + b"\0"):
            vm.put(name_at + i, 1, c)
        vm.put(ctx + 8 * args[0], 8, dir_inode)
        vm.put(ctx + 8 * args[1], 8, dentry)
        code = bpflsm.sec_name_program(OFF, MAPS, *args)
        return vm.run(code, ctx)

    def test_someone_else_is_stopped_and_it_is_noted(self):
        self.assertEqual(self.make(self.OUTSIDER), "deny")
        self.assertEqual(self.make(self.OUTSIDER, mark=None), "deny")
        self.assertIn(bpflsm.try_key(self.OUTSIDER, bpflsm.ROOT_MARK), self.v.tables.get("tries", {}))

    def test_its_registered_gate_makes_it(self):
        self.assertEqual(self.make(self.GATE), "allow")

    def test_not_its_guardian_even_registered(self):
        guard = 7780
        tables = self.tables()
        tables["who"][bpflsm.who_key(guard, bpflsm.ROLE_GUARD, self.TICKS)] = struct.pack("<I", 1)
        orig = self.tables
        self.tables = lambda **kw: tables
        try:
            self.assertEqual(self.make(guard), "deny", "solo el gate registrado crea esos nombres")
        finally:
            self.tables = orig

    def test_other_names_and_other_filesystems_pass(self):
        for name in (b"cilium", b"arx-sec", b"arx-sex-1", b"xarx-sec-1", b"arx-se"):
            self.assertEqual(self.make(self.OUTSIDER, name=name), "allow", name)
        self.assertEqual(self.make(self.OUTSIDER, magic=TMPFS_MAGIC), "allow", "fuera de bpffs")
        self.assertEqual(self.make(self.OUTSIDER, magic=bpflsm.BPF_FS_MAGIC | (1 << 32)), "deny",
                         "los 32 bits de abajo (jne32): un s_magic con el bit alto")

    def test_vacant_or_without_its_gate_alive_it_does_not_stop_anyone(self):
        """Un Arx que se fue en orden (vacante) o que murió a la fuerza no impide reinstalar en el mismo arranque."""
        self.assertEqual(self.make(self.OUTSIDER, vacant=True), "allow")
        self.assertEqual(self.make(self.OUTSIDER, gate_alive=False), "allow", "su gate murió (task_free)")
        self.assertEqual(self.make(self.OUTSIDER, gate_registered=False), "allow", "su gate ya no está registrado")

    def test_the_relay_alive_keeps_the_place_too(self):
        self.assertEqual(self.make(self.OUTSIDER, gate_alive=False, relay=True), "deny")

    def test_each_hook_reads_its_own_arguments(self):
        for args in ((0, 1), (1, 2), (2, 3)):
            self.assertEqual(self.make(self.OUTSIDER, args=args), "deny", args)
            self.assertEqual(self.make(self.GATE, args=args), "allow", args)
        with mock.patch.object(hookmode, "mode", lambda: hookmode.LSM):     # en la función, renin mira los dos lados
            layout = {b(OFF, MAPS): h for h, _l, b, _n in bpflsm.SEC_PROGRAMS if h in bpflsm.ROOT_NAME_HOOKS}
            self.assertEqual(len(layout), 3, "mkdir, symlink y create con (dir, dentry); link y el destino de rename")
            self.assertEqual(bpflsm.sec_link_program(OFF, MAPS), bpflsm.sec_name_program(OFF, MAPS, 1, 2))
            self.assertEqual(bpflsm.sec_renin_program(OFF, MAPS), bpflsm.sec_name_program(OFF, MAPS, 2, 3))
        for h in ("mkdir", "symlink", "create"):
            b = [p[2] for p in bpflsm.SEC_PROGRAMS if p[0] == h][0]
            self.assertEqual(b(OFF, MAPS), bpflsm.sec_name_program(OFF, MAPS, 0, 1), h)


class MountingOverWhatIsPinned(_Kernel, unittest.TestCase):
    """sb_mount y move_mount: encima del directorio del conjunto o de algo de dentro, solo el gate registrado o
    vacante."""

    def mount(self, pid, target, parent=None, mark=bpflsm.PIN_MARK, **kw):
        self.v = vm = self.vm(pid, self.tables(**kw), mark)
        ctx, sb, path, dentry, inode, pdentry, pinode = 0x1000, 0x4000, 0x20000, 0x30000, 0x30800, 0x40000, 0x40800
        vm.put(sb + OFF["s_dev"], 4, self.DEV)
        vm.put(ctx + 8, 8, path)
        vm.put(path + OFF["p_dentry"], 8, dentry)
        vm.put(dentry + OFF["d_inode"], 8, inode)
        vm.put(inode + OFF["i_ino"], 8, target)
        vm.put(inode + OFF["i_sb"], 8, sb)
        vm.put(dentry + OFF["d_parent"], 8, pdentry)
        vm.put(pdentry + OFF["d_inode"], 8, pinode)
        vm.put(pinode + OFF["i_ino"], 8, parent if parent is not None else 77)
        vm.put(pinode + OFF["i_sb"], 8, sb)
        return vm.run(bpflsm.sec_mount_program(OFF, MAPS), ctx)

    def test_over_the_set_or_inside_it_is_denied(self):
        self.assertEqual(self.mount(self.OUTSIDER, self.SETDIR), "deny")
        self.assertEqual(self.mount(self.OUTSIDER, self.FILE, parent=self.SETDIR), "deny", "sobre «who» de dentro")
        self.assertEqual(self.mount(self.OUTSIDER, self.SETDIR, mark=None), "deny")
        self.assertIn(bpflsm.try_key(self.OUTSIDER, bpflsm.PIN_MARK), self.v.tables.get("tries", {}))

    def test_elsewhere_the_gate_or_vacant_pass(self):
        self.assertEqual(self.mount(self.OUTSIDER, 5555, parent=self.ROOTDIR), "allow", "otro sitio de bpffs")
        self.assertEqual(self.mount(self.GATE, self.SETDIR), "allow")
        self.assertEqual(self.mount(self.OUTSIDER, self.SETDIR, vacant=True), "allow")

    def test_with_its_gate_dead_it_still_holds(self):
        """Lo fijado se guarda como quitarlo o moverlo: ocupado, aunque su gate haya muerto (falla cerrado)."""
        self.assertEqual(self.mount(self.OUTSIDER, self.SETDIR, gate_alive=False), "deny")

    def test_both_hooks_and_the_directory(self):
        progs = {p[0]: p[2] for p in bpflsm.SEC_PROGRAMS}
        self.assertIs(progs["mount"], bpflsm.sec_mount_program)
        self.assertIs(progs["mvmount"], bpflsm.sec_mount_program)
        self.assertIs(progs["rmdir"], bpflsm.sec_pin_program, "quitar su directorio, como quitar lo de dentro")


class TheDeathOfWhoIsRegistered(_Kernel, unittest.TestCase):
    """task_free: el líder de un proceso registrado se apunta en `gone` al liberarse; un hilo o alguien de fuera, no."""

    def free(self, pid, tgid, role=bpflsm.ROLE_GATE, registered=True, leader=None):
        tables = self.tables(gate_registered=False)
        if registered:
            tables["who"][bpflsm.who_key(tgid, role, self.TICKS)] = struct.pack("<I", 1)
        vm = self.vm(pid, tables, None)
        ctx, task = 0x1000, 0x8000
        vm.put(ctx, 8, task)
        vm.put(task + OFF["pid"], 4, pid)
        vm.put(task + OFF["tgid"], 4, tgid)
        vm.put(task + OFF["group_leader"], 8, task if leader is None else leader)
        vm.put(task + OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK + 5)
        self.assertEqual(vm.run(bpflsm.sec_free_program(OFF, MAPS), ctx), "allow", "no niega nada")
        return set(vm.tables.get("gone", {}))

    def test_a_task_that_was_never_born_is_not_its_creator(self):
        """P2 (rev-pinancla): copy_process falla en alloc_pid y la tarea se libera aún copia del gate (su pid, tgid y
        comienzo) con el líder de él: el gate vivo no se apunta en `gone`."""
        self.assertEqual(self.free(self.GATE, self.GATE, leader=0x9000), set())
        self.assertEqual(self.free(self.GATE, self.GATE), {bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS)},
                         "control: el líder de verdad, sí")

    def test_a_registered_process_that_goes(self):
        for role in (bpflsm.ROLE_GATE, bpflsm.ROLE_GUARD, bpflsm.ROLE_RELAY):
            self.assertEqual(self.free(self.GATE, self.GATE, role), {bpflsm.who_key(self.GATE, role, self.TICKS)}, role)

    def test_a_thread_or_someone_unregistered(self):
        self.assertEqual(self.free(self.GATE + 1, self.GATE), set(), "un hilo")
        self.assertEqual(self.free(self.OUTSIDER, self.OUTSIDER, registered=False), set())


class ASetWithLittleRoomInItsIds(unittest.TestCase):
    """Un conjunto de una versión anterior con 16 sitios en «ids»: con los mapas del gate que se va y los del que llega
    no caben `lead` y `gone`. Lo que no cabe no queda a medias, nadie lo pide por su id antes de estar en «ids», se dice,
    y en cuanto hay sitio (el gate anterior se fue: prune_ids) se completa."""

    def guard(self, room):
        g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-90", {"ids": 6, "who": 3, "occupied": 7}, {}, False)
        g.schema = bpflsm.SYSCTL_SCHEMA            # le faltan los de pinroot: `lead` y `gone`
        self.room, self.calls, self.next = room, [], 40

        def create(ks, vs, n, kname, kind=None, flags=0):
            self.next += 1
            self.calls.append(("create", kname))
            return self.next

        def update(fd, k, v):
            if fd == 6:
                if self.room <= 0:
                    raise bpflsm.BpfError(errno.E2BIG, "E2BIG")
                self.room -= 1
            self.calls.append(("ids" if fd == 6 else "map", fd))

        return g, [mock.patch.object(bpflsm, "map_create", create),
                   mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 500 + fd}),
                   mock.patch.object(bpflsm, "map_update", update),
                   mock.patch.object(bpflsm, "replace_pin", lambda fd, path: self.calls.append(("pin", path))),
                   mock.patch.object(bpflsm, "map_delete", lambda fd, k: self.calls.append(("unlist", fd))),
                   mock.patch.object(bpflsm.os, "close", lambda fd: self.calls.append(("close", fd))),
                   mock.patch.object(bpflsm.SecretGuard, "set_lead", lambda g: self.calls.append(("lead",)))]

    def run_ensure(self, g, patches):
        for p in patches:
            p.start()
        try:
            g.ensure_maps()
        finally:
            for p in reversed(patches):
                p.stop()

    def test_without_room_nothing_is_left_half_done(self):
        g, ps = self.guard(room=0)
        with self.assertRaises(OSError) as got:
            self.run_ensure(g, ps)
        self.assertEqual(got.exception.errno, errno.E2BIG)
        self.assertNotIn("lead", g.fds)
        self.assertNotIn(("lead",), self.calls)
        self.assertFalse([c for c in self.calls if c[0] == "pin"], "nada fijado")
        self.assertIn(("close", 41), self.calls, "el mapa que no cupo se suelta")

    @staticmethod
    def after():
        """Los mapas de los esquemas posteriores a sysctlguard, cada uno una vez aunque lo traiga más de un esquema."""
        return list(dict.fromkeys(n for v, ns in sorted(bpflsm.SEC_NEW_MAPS.items()) if v > bpflsm.SYSCTL_SCHEMA for n in ns))

    def test_room_for_one_and_then_for_the_other(self):
        g, ps = self.guard(room=1)
        with self.assertRaises(OSError):
            self.run_ensure(g, ps)
        self.assertIn("lead", g.fds)
        self.assertNotIn("gone", g.fds)
        self.assertNotIn(("lead",), self.calls, "sin `gone`, `lead` no se pone a contar")
        after = self.after()
        rest = len(after) - 1
        self.room, self.calls = rest, []
        g2, ps2 = self.guard(room=rest)
        g2.fds, g2.ids, g2._made_maps = g.fds, g.ids, g._made_maps
        self.run_ensure(g2, ps2)
        made = [c[1] for c in self.calls if c[0] == "create"]
        self.assertEqual(made, [bpflsm.SEC_MAP_SPECS[n][3] for n in after[1:]], "solo lo que faltaba")
        self.assertEqual(self.calls.count(("lead",)), 1)

    def test_lead_counts_even_if_what_the_trees_add_does_not_fit(self):
        """Los mapas de los árboles de Arx van detrás de `lead` y `gone`: si no caben, `lead` ya cuenta."""
        g, ps = self.guard(room=2)
        with self.assertRaises(OSError):
            self.run_ensure(g, ps)
        self.assertIn("gone", g.fds)
        self.assertIn(("lead",), self.calls)
        self.assertNotIn("roots", g.fds)
        self.assertEqual(bpflsm.SEC_NEW_MAPS[bpflsm.ROOT_SCHEMA], ("lead", "gone"))
        self.assertLess(bpflsm.ROOT_SCHEMA, bpflsm.TREE_SCHEMA, "los de pinroot, antes que los de los árboles")

    def test_a_set_of_pinroot_keeps_its_lead_and_gone(self):
        """Uno del esquema de pinroot ya tiene `lead` y `gone`: al subirlo solo se crean los de los esquemas que le faltan
        (los árboles); si no caben, lo suyo sigue como estaba."""
        g, ps = self.guard(room=0)
        g.schema = bpflsm.ROOT_SCHEMA
        g.fds.update(lead=21, gone=22)
        with self.assertRaises(OSError):
            self.run_ensure(g, ps)
        self.assertNotIn(("create", b"arx_sec_lead"), self.calls)
        self.assertNotIn(("create", b"arx_sec_gone"), self.calls)
        self.assertEqual((g.fds["lead"], g.fds["gone"]), (21, 22))

    def test_each_map_is_listed_before_it_is_pinned(self):
        after = self.after()
        n = len(after)
        g, ps = self.guard(room=n)
        self.run_ensure(g, ps)
        order = [c[0] for c in self.calls if c[0] in ("create", "ids", "pin")]
        self.assertEqual(order, ["create", "ids", "pin"] * n)
        self.assertLessEqual(set(after), set(g.fds))

    def test_the_gate_says_it_and_goes_on(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events = __import__("threading").Lock(), []
        held = []
        k.creating = lambda: (held.append("in"), contextlib.nullcontext())[1]
        k.sec = mock.Mock(path=SET)
        k.sec.upgrade_programs.side_effect = bpflsm.BpfError(errno.E2BIG, "E2BIG")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            k._mend_set({}, upgrade=True)
            k._mend_set({}, upgrade=True)
        self.assertEqual(held, ["in", "in"], "con el guardián de módulos cerrado mientras se crean")
        self.assertEqual(k.sec_state, "kernel (old programs: no room in its ids)")
        self.assertEqual(out.getvalue().count("sitio para los mapas de esta versión"), 1, "se dice una vez")
        self.assertGreater(k._mend_next, 0, "y se vuelve a intentar más tarde")


class TheGateSaysItMadeTheSet(unittest.TestCase):
    def test_no_anchor_number_is_used_twice(self):
        """Las anclas de cada rama (la parada, la purga, el paquete, kdump, gate-vuelve, pinroot…) van en el mismo mapa:
        dos con el mismo número se leerían una por otra."""
        nums = {}
        for name in dir(bpflsm):
            if name.startswith("ANCHOR_") and isinstance(getattr(bpflsm, name), int):
                nums.setdefault(getattr(bpflsm, name), []).append(name)
        self.assertEqual({n: v for n, v in nums.items() if len(v) > 1}, {})
        self.assertEqual(bpflsm.ANCHOR_SET_MADE, 15)

    def test_the_gate_marks_the_set_it_makes(self):
        sec = mock.Mock(path="/sys/fs/bpf/arx-sec-9")
        with mock.patch.object(selfprotect, "_boot_id", lambda: "boot"), \
                mock.patch.object(selfprotect, "_soft_count", lambda: 2):
            selfprotect.Keeper._mark_made(sec)
        args = sec.anchor_put.call_args
        self.assertEqual(args[0][:3], (bpflsm.ANCHOR_SET_MADE, 2, 0))
        self.assertEqual(args[0][4], selfprotect._made_digest("boot", "arx-sec-9"))
        self.assertTrue(args[1]["only"])


class TheSchemaMovesWithTheSetPrograms(unittest.TestCase):
    """Un conjunto lleva los programas del gate que lo creó, y quien adopta uno de esquema menor pone los suyos
    (upgrade_programs compara por orden). Si los programas o los mapas del conjunto cambian sin subir SET_SCHEMA, un
    conjunto de antes se daría por actualizado y se quedaría con lo de antes: esta huella lo para. Al cambiarlos: el
    esquema de la release + 1, los programas de antes en bpflsm_hist y la huella nueva aquí."""
    # 6 sysctlguard; 7 pinroot; 8 los árboles de Arx (sus mapas y sus programas); 9 sus programas, los registrados antes;
    # 10 los de coreguard (sus mapas y sus programas) y quién mandó la última señal al gate; 11 los paquetes comprobados;
    # 12 los intentos, uno por destino distinto; 13 las versiones de recuperación (keepguard);
    # 14 lo que se niega al guardián registrado al abrir lo del conjunto; 15 las versiones en LVM;
    # 16 el guardián registrado mira los programas de sysctl; 17 el mapa de las dos mitades del TPM;
    # 18 el valor de salida del conjunto (su mapa, el programa que lo admite y el que da los mapas); 19 la marca de
    # quitar un directorio de los árboles
    PRINTS = {8: "784b629e65204f4d", 9: "06ac0e289f1784a6",
              10: "34544dfa341140a7", 11: "94af0d3c0d609cf5", 12: "848e9b6f1d20d3a1",
              13: "4e45782c0c432b50", 14: "202d0f3572c2b777",
              15: "6280abd72be17a8e", 16: "3be9b9fcd097d299", 17: "64d6888d9c03f483", 18: "91253199199e4a48",
              19: "2115dd034f41dcc8"}
    # los mismos, como van en un núcleo sin bpf en lsm= (hookmode)
    PRINTS_FMODRET = {18: "9e5c543a4357b1f4", 19: "2185a30a367f50b7"}
    OFF = {"group_leader": 1, "start": 2, "f_inode": 3, "i_ino": 4, "i_sb": 5, "s_dev": 6, "d_inode": 7, "mnt_sb": 8,
           "map_id": 9, "i_generation": 10, "tgid": 11, "pid": 12, "s_magic": 13, "d_name": 14, "qstr_name": 15,
           "p_dentry": 16, "d_parent": 17, "p_type": 18, "p_len": 19, "p_insns": 20, "p_aux": 21, "a_id": 22, "a_dst": 23,
           "real_parent": 24, "f_path": 25, "f_mode": 26, "ia_valid": 27, "setattr_dentry": 1,
           "m_mnt": 28, "m_id": 29, "m_group": 30, "m_parent": 31, "sysctl_entry": 32, "procname": 33, "i_flags": 34,
           "i_mode": 35, "i_rdev": 36, "loginuid": 37, "sessionid": 38, "mm": 39, "exe_file": 40, "task_fs": 41,
           "fs_root": 42, "path_dentry": 43, "thread_pid": 44, "pid_level": 45, "pid_numbers": 46, "upid_ns": 47,
           "child_reaper": 48, "cgroups": 49, "dfl_cgrp": 50, "cg_level": 51, "kn": 52, "cg_self": 53, "css_parent": 54,
           "kn_name": 55, "d_sb": 62, "s_root": 63, "btrfs": {"btrfs_root": 1, "btrfs_vfs_inode": 2, "btrfs_anon_dev": 3},
           "event_attr": 56, "attr_type": 57, "swap_calls": (224, 225),
           "kexec_regs": {"nr": 58, "nr_size": 8, "load_nr": 246, "load_flags": 59, "load_segs": 60, "file_nr": 320,
                          "file_flags": 61},
           "reasons": {"LOCKDOWN_KCORE": 20, "LOCKDOWN_DEV_MEM": 2, "LOCKDOWN_MODULE_SIGNATURE": 1, "LOCKDOWN_KPROBES": 22,
                       "LOCKDOWN_HIBERNATION": 5, "LOCKDOWN_BPF_READ_KERNEL": 23, "LOCKDOWN_BPF_WRITE_USER": 16}}

    def fingerprint(self, mode):
        with mock.patch.object(hookmode, "mode", lambda: mode):
            return self._fingerprint()

    def _fingerprint(self):
        import hashlib
        m = {n: 3 + i for i, n in enumerate(bpflsm.SEC_MAP_SPECS)}
        h = hashlib.sha256()
        for hook, link, build, kname in bpflsm.SEC_PROGRAMS:
            h.update(f"{hook}|{link}|{kname.decode()}|".encode() + build(self.OFF, m))
        for name, (ks, vs, _n, kname) in sorted(bpflsm.SEC_MAP_SPECS.items()):
            kind = getattr(bpflsm, "SEC_MAP_KINDS", {}).get(name)
            h.update(f"{name}|{ks}|{vs}|{kname.decode()}|{name in bpflsm.SEC_RDONLY_PROG}|"
                     f"{name in bpflsm.SEC_ANY_FD}".encode() + (f"|{kind}".encode() if kind else b""))
        return h.hexdigest()[:16]

    def test_the_programs_and_maps_change_only_with_the_schema(self):
        for mode, prints in ((hookmode.LSM, self.PRINTS), (hookmode.FMODRET, self.PRINTS_FMODRET)):
            with self.subTest(mode=mode):
                self.assertIn(bpflsm.SET_SCHEMA, prints, "un esquema nuevo: su huella aquí")
                self.assertEqual(self.fingerprint(mode), prints[bpflsm.SET_SCHEMA],
                                 "los programas o los mapas del conjunto cambiaron: sube SET_SCHEMA (la release + 1), "
                                 "pon los de antes en bpflsm_hist y la huella nueva aquí")

    def test_pinroot_is_this_schema(self):
        self.assertLessEqual(bpflsm.ROOT_SCHEMA, bpflsm.SET_SCHEMA)
        self.assertLess(bpflsm.GEN_SCHEMA, bpflsm.SET_SCHEMA)


class TheLiveGateIsNotGone(unittest.TestCase):
    def test_it_takes_its_own_key_out_of_gone(self):
        g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-60", {"gone": 9}, {}, True)
        done = []
        with mock.patch.object(bpflsm, "map_delete", lambda fd, k: done.append((fd, k))):
            g.not_gone(b"k" * 16)
        self.assertEqual(done, [(9, b"k" * 16)])
        with mock.patch.object(bpflsm, "map_delete", mock.Mock(side_effect=OSError(2, "ENOENT"))):
            g.not_gone(b"k" * 16)
        bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-61", {}, {}, True).not_gone(b"k" * 16)   # un conjunto de antes

    def test_the_gate_does_it_in_each_pass(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k._me = __import__("threading").Lock(), [], lambda: (300, 9)
        k.sec, k.sec_state = mock.Mock(path=SET, pinned=True, created=False), "kernel"
        k._live_guard = lambda: None
        k.sec.set_who.side_effect = RuntimeError("stop")
        with self.assertRaises(RuntimeError):
            k._sync_secrets()
        k.sec.not_gone.assert_called_once_with(bpflsm.who_key(300, bpflsm.ROLE_GATE, 9))


class TheSetCarriesItsPlace(unittest.TestCase):
    def test_the_new_hooks_are_optional_and_named_for_the_kernel(self):
        new = {"rmdir", "mkdir", "symlink", "create", "link", "renin", "mount", "mvmount", "free"}
        self.assertLessEqual(new, set(bpflsm.SEC_OPTIONAL_HOOKS))
        links = {p[1] for p in bpflsm.SEC_PROGRAMS}
        self.assertEqual(links, set(bpflsm.SEC_LINKS))
        for _h, _l, _b, kname in bpflsm.SEC_PROGRAMS:
            self.assertLessEqual(len(kname), 15, kname)
        self.assertEqual(bpflsm.SEC_HOOKS["renin"], bpflsm.SEC_HOOKS["rename"], "dos programas en inode_rename")
        self.assertLessEqual(bpflsm.ROOT_SCHEMA, bpflsm.SET_SCHEMA)
        self.assertNotIn(bpflsm.ROOT_MARK, (bpflsm.PIN_MARK, bpflsm.MAPW_MARK, bpflsm.MOUNT_MARK, bpflsm.EXEW_MARK,
                                            bpflsm.SECRET_MARK, bpflsm.PTRACE_MARK, bpflsm.CG_MARK,
                                            bpflsm.ARXFILE_MARK, bpflsm.DEV_MARK))

    def test_without_what_they_need_from_btf_those_hooks_are_not_used(self):
        class Btf:
            def __init__(self, missing):
                self.missing = missing

            def find(self, kind, name):
                return None if name == bpflsm.SETATTR_HOOK else 5

            def member(self, s, f):
                return None if f in self.missing else 8
        got = bpflsm.sec_offsets(Btf({"name"}))
        self.assertIsNotNone(got, "lo de antes sigue")
        self.assertTrue(all(got[h] is None for h in bpflsm.ROOT_NAME_HOOKS))
        self.assertEqual(got["mount"], 5)
        got = bpflsm.sec_offsets(Btf({"pid"}))
        self.assertIsNone(got["free"])
        self.assertEqual(got["mkdir"], 5)
        self.assertIsNone(bpflsm.sec_offsets(Btf({"i_ino"})), "lo que necesitan todos, sí")

    def test_the_maps_of_the_place(self):
        self.assertIn("lead", bpflsm.SEC_RDONLY_PROG)
        self.assertNotIn("gone", bpflsm.SEC_RDONLY_PROG, "lo escribe sec_free_program")
        self.assertIn("gone", bpflsm.SEC_ANY_FD)
        self.assertLessEqual({"lead", "gone"}, set(bpflsm.SEC_OPTIONAL), "un conjunto de antes no los lleva")

    def test_no_loop_takes_the_name_of_a_parameter_still_in_use(self):
        """En todo el paquete: un bucle no reutiliza el nombre de un parámetro que se lee después de él."""
        import ast
        import pathlib
        found = []
        for path in sorted(pathlib.Path(bpflsm.__file__).parents[1].rglob("*.py")):
            for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                args = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
                names = [n for n in ast.walk(fn) if isinstance(n, ast.Name)]
                for loop in (n for n in ast.walk(fn) if isinstance(n, (ast.For, ast.AsyncFor))):
                    taken = args & {n.id for n in ast.walk(loop.target) if isinstance(n, ast.Name)}
                    later = {n.id for n in names if isinstance(n.ctx, ast.Load) and n.lineno > loop.end_lineno}
                    found += [f"{path.name}:{loop.lineno} {fn.name} {n}" for n in sorted(taken & later)]
        self.assertEqual(found, [])

    def test_create_names_its_gate_and_closes_gone(self):
        upd = {}
        made = iter(range(40, 80))
        with mock.patch.object(bpflsm, "map_create", lambda *a, **kw: next(made)), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 500 + fd}), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: upd.setdefault(fd, {}).__setitem__(k, v)), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: {h: None for h in bpflsm.SEC_HOOKS} | {"x": 1}), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "set_dir_fd", lambda p: None), \
                mock.patch.object(bpflsm, "SEC_PROGRAMS", ()):
            g = bpflsm.SecretGuard.create((4242, 99), pin=False)
        ids_fd, lead_fd = g.fds["ids"], g.fds["lead"]
        self.assertEqual(upd[lead_fd][struct.pack("<I", bpflsm.LEAD_GATE)],
                         bpflsm.who_key(4242, bpflsm.ROLE_GATE, 99))
        self.assertEqual(upd[ids_fd][struct.pack("<I", g.ids["gone"])], struct.pack("<I", bpflsm.IDS_ANY_FD))
        self.assertEqual(upd[ids_fd][struct.pack("<I", g.ids["lead"])], struct.pack("<I", 1))

    def test_who_is_written_and_lead_follows_it(self):
        g = bpflsm.SecretGuard(SET, {"who": 3, "lead": 9, "gone": 10}, {}, False)
        kern = {3: {}, 9: {}, 10: {}}
        gate, guard = (10, bpflsm.ROLE_GATE, 5), (11, bpflsm.ROLE_GUARD, 6)
        relay, dead = (12, bpflsm.ROLE_RELAY, 7), bpflsm.who_key(9, bpflsm.ROLE_GATE, 4)
        kern[10][dead] = b"\1" + bytes(7)
        kern[10][bpflsm.who_key(*gate)] = b"\1" + bytes(7)
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: kern[fd].__setitem__(k, v)), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: kern[fd].pop(k, None) is not None), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: dict(kern[fd])):
            g.set_who({gate, guard, relay})
            self.assertEqual(kern[9], {struct.pack("<I", 0): bpflsm.who_key(*gate),
                                       struct.pack("<I", 1): bpflsm.who_key(*relay)})
            self.assertEqual(set(kern[10]), {bpflsm.who_key(*gate)}, "de `gone`, fuera lo de quien ya no está")
            g.set_who({guard})
            self.assertEqual(kern[9], {}, "sin gate ni relevo registrados, nadie guarda el sitio")
        g2 = bpflsm.SecretGuard(SET, {"who": 3}, {}, False)
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: None), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: True):
            g2.set_who({gate})              # un conjunto de antes, sin `lead`: lo de siempre


class OnlyRealDirectoriesOfThatBpffs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        os.mkdir(os.path.join(self.tmp, "arx-sec-1"))
        os.mkdir(os.path.join(self.tmp, "elsewhere"))
        os.symlink(os.path.join(self.tmp, "elsewhere"), os.path.join(self.tmp, "arx-sec-2"))
        open(os.path.join(self.tmp, "arx-sec-3"), "w").close()

    def sets(self, ok=True):
        with mock.patch.object(bpflsm, "pin_root", lambda: self.tmp), \
                mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: ok):
            return [os.path.basename(p) for p in bpflsm.secret_sets()]

    def test_a_link_or_a_file_is_not_a_set(self):
        self.assertEqual(self.sets(), ["arx-sec-1"])

    def test_not_a_bpffs_nothing_is_a_set(self):
        self.assertEqual(self.sets(ok=False), [])
        self.assertEqual(self.sets(ok=None), ["arx-sec-1"], "fuera de Linux no se puede preguntar")

    def test_another_device_is_not_that_bpffs(self):
        real = os.lstat

        def lstat(p):
            st = real(p)
            if p.endswith("arx-sec-1"):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1) + tuple(st)[3:])
            return st
        with mock.patch.object(bpflsm.os, "lstat", lstat):
            self.assertEqual(self.sets(), [], "algo montado encima")

    def test_an_explicit_root_is_left_as_it_was(self):
        self.assertEqual(sorted(os.path.basename(p) for p in bpflsm.secret_sets(self.tmp)),
                         ["arx-sec-1", "arx-sec-2", "arx-sec-3"])


class _ShapeKernel:
    """bpffs y el núcleo de mentira para set_shape_why: los mapas (id = 100 + su posición), sus enlaces y programas."""
    TAG = {}

    def __init__(self, test, ids_value=None, drop=(), wrong_map=None, foreign=(), gone_in_use=None, unlisted=None,
                 no_rdonly=None, other_set=None, other_hook=None, wrong_kind=None):
        self.t = test
        self.wrong_kind = wrong_kind
        names = bpflsm.SEC_MAPS + bpflsm.SEC_OPTIONAL
        self.id = {n: 100 + i for i, n in enumerate(names)}
        self.listed = {self.id[n]: (bpflsm.IDS_ANY_FD if n in bpflsm.SEC_ANY_FD else 1) for n in names}
        if ids_value is not None:
            self.listed[self.id["gone"]] = ids_value
        if unlisted is not None:
            self.listed.pop(self.id[unlisted])          # un mapa en su sitio que el conjunto no lista
        self.drop, self.wrong_map, self.foreign = set(drop), wrong_map, set(foreign)
        self.no_rdonly, self.other_set, self.other_hook = no_rdonly, other_set, other_hook
        self.gone_in_use = gone_in_use or self.id["gone"]
        self.fds, self.next = {}, 300

    def _fd(self, what):
        self.next += 1
        self.fds[self.next] = what
        return self.next

    def obj_get(self, path, flags=0):
        name = os.path.basename(path)
        if name in self.drop:
            raise bpflsm.BpfError(2, "No such file or directory")
        if name in bpflsm.SEC_ANY_FD:
            raise bpflsm.BpfError(1, "Operation not permitted")
        return self._fd(("map", name) if not name.startswith("l_") else ("link", name))

    def map_info(self, fd):
        kind, name = self.fds[fd]
        if kind == "stand":
            return {"id": 900 + fd, "key": 0, "value": 0, "flags": 0}
        ks, vs, _n, _k = bpflsm.SEC_MAP_SPECS[name]
        flags = bpflsm.BPF_F_RDONLY_PROG if name in bpflsm.SEC_RDONLY_PROG and name != self.no_rdonly else 0
        if name == self.wrong_map:
            vs += 1
        kind = bpflsm.SEC_MAP_KINDS.get(name, (bpflsm.BPF_MAP_TYPE_HASH, 0))[0]
        if name == self.wrong_kind:
            kind = bpflsm.BPF_MAP_TYPE_HASH if kind != bpflsm.BPF_MAP_TYPE_HASH else bpflsm.BPF_MAP_TYPE_ARRAY
        return {"id": self.id[name], "key": ks, "value": vs, "flags": flags, "type": kind}

    def map_create(self, ks, vs, n, kname, kind=None, flags=0):
        return self._fd(("stand", kname))

    def map_items(self, fd, ks, vs, limit=0):
        return {struct.pack("<I", k): struct.pack("<I", v) for k, v in self.listed.items()}

    def link_program(self, lfd):
        link = self.fds[lfd][1]
        hook = next(h for h, l_, _b, _k in bpflsm.SEC_PROGRAMS if l_ == link)
        pfd = self._fd(("prog", link))
        tag = b"F" * 8 if link in self.foreign else link.encode()[:8].ljust(8, b".")
        at = self.other_hook if link == "l_open" and self.other_hook else hook   # el mismo programa, en otro gancho
        return pfd, ("linfo", at), ("pinfo", tag, at)

    def prog_load(self, insns, btf_id, kname, **_kw):
        return self._fd(("loaded", insns, btf_id)), ""

    def obj_info(self, fd, size=88):
        kind = self.fds[fd]
        if kind[0] == "loaded":
            hook = next(h for h, _l, _b, k in bpflsm.SEC_PROGRAMS if self.hooks[h] == kind[2])
            link = next(l_ for h, l_, _b, _k in bpflsm.SEC_PROGRAMS if h == hook and
                        self.builds[l_] == kind[1])
            return ("pinfo", link.encode()[:8].ljust(8, b"."), hook)
        raise AssertionError(kind)

    def prog_map_ids(self, pfd):
        kind = self.fds[pfd]
        if kind[0] == "loaded":
            return [self.id["who"], self.id["tries"]] + ([self.stand_id] if b"GONE" in kind[1] else [])
        link = kind[1]
        uses_gone = link in ("l_free", "l_mkdir")
        who = 777 if link == self.other_set else self.id["who"]   # el «who» de otro conjunto
        return [who, self.id["tries"]] + ([self.gone_in_use] if uses_gone else [])

    def run(self):
        off = {h: 1000 + i for i, h in enumerate(bpflsm.SEC_HOOKS)}
        self.hooks = off
        progs = []
        self.builds = {}
        for h, link, _b, k in bpflsm.SEC_PROGRAMS:
            code = link.encode() + (b"GONE" if link in ("l_free", "l_mkdir") else b"")
            self.builds[link] = code
            progs.append((h, link, (lambda c: lambda o, m: c)(code), k))
        stand_ids = []

        def map_info(fd):
            got = self.map_info(fd)
            if self.fds[fd][0] == "stand":
                stand_ids.append(got["id"])
                self.stand_id = got["id"]
            return got
        with mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "SEC_PROGRAMS", progs), \
                mock.patch.object(bpflsm, "old_builds", lambda link: ()), mock.patch.object(hookargs, "of", lambda tid: {}), \
                mock.patch.object(bpflsm, "obj_get", self.obj_get), \
                mock.patch.object(bpflsm, "map_info", map_info), \
                mock.patch.object(bpflsm, "map_create", self.map_create), \
                mock.patch.object(bpflsm, "map_items", self.map_items), \
                mock.patch.object(bpflsm, "link_program", self.link_program), \
                mock.patch.object(bpflsm, "prog_load", self.prog_load), \
                mock.patch.object(bpflsm, "obj_info", self.obj_info), \
                mock.patch.object(bpflsm, "prog_tag", lambda pinfo: pinfo[1]), \
                mock.patch.object(bpflsm, "prog_map_ids", self.prog_map_ids), \
                mock.patch.object(bpflsm, "prog_attach_btf_id", lambda pinfo: off[pinfo[2]]), \
                mock.patch.object(bpflsm, "link_hook_ok", lambda linfo, pinfo, btf_id, ref=None:
                                  btf_id == off[linfo[1]] and pinfo[2] == linfo[1]), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None):
            return bpflsm.set_shape_why(SET)


class WhatIsLookedAtAndRemembered(unittest.TestCase):
    SET = "/sys/fs/bpf/arx-sec-70"

    def setUp(self):
        selfprotect._shape_cache.clear()
        self.addCleanup(selfprotect._shape_cache.clear)

    def test_the_shape_is_remembered_for_that_who_only(self):
        calls = []
        with mock.patch.object(bpflsm, "set_shape_why", lambda p: calls.append(p) or None):
            selfprotect._set_shape_why(self.SET, 7)
            selfprotect._set_shape_why(self.SET, 7)
            selfprotect._set_shape_why(self.SET, 8)
        self.assertEqual(len(calls), 2, "otro «who» en ese sitio: otro conjunto")

    def _asked(self, role=None, listed=bpflsm.IDS_ANY_FD, there=bpflsm.SEC_ANY_FD, ticks=77):
        """Qué mapas pide set_ids en un conjunto cuyo `who` lleva a este proceso (con `role`) o no."""
        asked, fds = [], {}

        def obj_get(path, flags=0):
            name = os.path.basename(path)
            asked.append(name)
            fds[len(fds) + 500] = name
            return len(fds) + 499

        def map_items(fd, ks, vs, limit=0):
            if fds[fd] == "who":
                return {} if role is None else {bpflsm.who_key(os.getpid(), role, 77): b""}
            return {struct.pack("<I", i): struct.pack("<I", listed) for i, _n in enumerate(there)}
        from arx.modules import arxprog
        with mock.patch.object(bpflsm, "obj_get", obj_get), mock.patch.object(bpflsm, "map_items", map_items), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 9}), \
                mock.patch.object(bpflsm.os.path, "lexists", lambda p: os.path.basename(p) in there), \
                mock.patch.object(arxprog, "stat_fields", lambda p: [b"0"] * 19 + [b"%d" % ticks]), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None):
            selfprotect.set_ids(self.SET)
        return set(asked) & set(bpflsm.SEC_ANY_FD)

    def test_what_is_only_given_to_who_is_registered_is_not_asked_for_by_the_rest(self):
        every = set(bpflsm.SEC_ANY_FD)
        self.assertEqual(self._asked(), set(), "sin registrar: ni se piden")
        for role in (bpflsm.ROLE_GATE, bpflsm.ROLE_GUARD, bpflsm.ROLE_RELAY):
            self.assertEqual(self._asked(role), every, "registrado: se los dan")
        self.assertEqual(self._asked(bpflsm.ROLE_WATCH), set(), "con ese papel tampoco se dan")
        self.assertEqual(self._asked(bpflsm.ROLE_GATE, ticks=78), set(), "el pid de otro que ya no está")
        self.assertEqual(self._asked(listed=1), every, "un conjunto de antes, que los da para leer")

    def test_the_shape_is_the_same_without_asking_for_them(self):
        asked = []
        for lists in (True, False):
            k = _ShapeKernel(self)
            get = k.obj_get
            k.obj_get = lambda path, flags=0: (asked.append((lists, os.path.basename(path))), get(path, flags))[1]
            back = frozenset(bpflsm.SEC_ANY_FD) if lists else frozenset()
            with mock.patch.object(bpflsm, "held_back", lambda path, ids_fd=None: back):
                self.assertIsNone(k.run())
        self.assertFalse({n for on, n in asked if on} & set(bpflsm.SEC_ANY_FD))
        self.assertTrue({n for on, n in asked if not on} >= set(bpflsm.SEC_ANY_FD))

    def test_only_the_maps_kept_from_who_is_not_registered_may_be_refused(self):
        def obj_get(path, flags=0):
            if os.path.basename(path) in refused:
                raise bpflsm.BpfError(1, "EPERM")
            return 5
        with mock.patch.object(bpflsm, "obj_get", obj_get), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 9}), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            refused = set(bpflsm.SEC_ANY_FD)
            self.assertNotIn("gone", selfprotect.set_ids(self.SET))
            for name in [n for n in bpflsm.SEC_OPTIONAL if n not in bpflsm.SEC_ANY_FD][:1] + ["files"]:
                refused = {name}
                with self.assertRaises(OSError, msg=name):
                    selfprotect.set_ids(self.SET)

    def test_with_a_secrets_file_the_shape_still_counts(self):
        with mock.patch.object(selfprotect, "_set_name_ok", lambda p: True), \
                mock.patch.object(bpflsm, "obj_get", mock.Mock(side_effect=[bpflsm.BpfError(1, "EPERM"), 5])), \
                mock.patch.object(selfprotect, "_guarded_idents", lambda: [("/var/lib/arx/gate-totp.json", (1, 2))]), \
                mock.patch.object(bpflsm, "file_listed", lambda fd, d, i: True), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect.os, "open", mock.Mock(side_effect=PermissionError(1, "EPERM"))), \
                mock.patch.object(selfprotect, "_set_shape_why", lambda p, who_ino=None: "foreign l_open"):
            self.assertEqual(selfprotect.set_not_arx(self.SET, registered=False), "foreign l_open")

    def test_ready_waits_also_while_systemd_does_not_tell(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec, k.sec_state = None, "waiting"
        for holder, want in (("arx", True), ("unknown", True), ("none", False), ("other", False)):
            with mock.patch.object(selfprotect, "_secret_sets_quiet", lambda: [self.SET]), \
                    mock.patch.object(selfprotect, "_set_holder", lambda p, h=holder: h):
                self.assertEqual(k.ready_pending(), want, holder)


class WhatAnArxSetLooksLikeFromOutside(unittest.TestCase):
    def test_an_arx_set(self):
        self.assertIsNone(_ShapeKernel(self).run())

    def test_a_map_of_another_shape(self):
        self.assertEqual(_ShapeKernel(self, wrong_map="who").run(), "map who")

    def test_a_program_that_is_not_arx(self):
        self.assertEqual(_ShapeKernel(self, foreign=("l_open",)).run(), "foreign l_open")
        self.assertEqual(_ShapeKernel(self, foreign=("l_mount",)).run(), "foreign l_mount", "un opcional, si está")

    def test_a_required_link_missing_and_an_optional_one(self):
        self.assertEqual(_ShapeKernel(self, drop=("l_map",)).run(), "missing l_map")
        self.assertIsNone(_ShapeKernel(self, drop=("l_free", "l_mkdir", "lead")).run(), "un conjunto de antes")

    def test_what_only_the_registered_open_must_be_listed_so(self):
        """`gone` no se abre sin estar registrado: el programa fijado tiene que usar en su sitio un mapa que el conjunto
        lista como tal (IDS_ANY_FD)."""
        self.assertIsNone(_ShapeKernel(self).run())
        self.assertEqual(_ShapeKernel(self, ids_value=1).run(), "foreign l_mkdir")
        k = _ShapeKernel(self)
        k.gone_in_use = k.id["who"]
        self.assertEqual(k.run(), "foreign l_mkdir", "un mapa del conjunto en el sitio de `gone`")

    def test_a_map_the_set_does_not_list(self):
        self.assertEqual(_ShapeKernel(self, unlisted="files").run(), "map files")

    def test_a_map_programs_could_write(self):
        self.assertEqual(_ShapeKernel(self, no_rdonly="who").run(), "map who", "sin RDONLY_PROG")

    def test_a_map_of_another_type(self):
        """Los árboles de Arx: `roots` es un ARRAY y `store` un LPM_TRIE: un HASH con su misma clave y valor en su sitio no es el de Arx."""
        self.assertEqual(_ShapeKernel(self, wrong_kind="roots").run(), "map roots")
        self.assertEqual(_ShapeKernel(self, wrong_kind="store").run(), "map store")
        self.assertEqual(_ShapeKernel(self, wrong_kind="who").run(), "map who", "y uno de siempre que no sea HASH")

    def test_a_program_with_the_maps_of_another_set(self):
        self.assertEqual(_ShapeKernel(self, other_set="l_open").run(), "foreign l_open")

    def test_the_program_of_arx_on_another_hook(self):
        self.assertEqual(_ShapeKernel(self, other_hook="kill").run(), "foreign l_open")


class TheGateWaitsOnlyForArx(unittest.TestCase):
    def setUp(self):
        # el anotado por el gate de este arranque: lo comprueba cada prueba que lo necesita (TheRecordedSetOnly)
        p = mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None)
        p.start()
        self.addCleanup(p.stop)

    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events = []
        k._me = lambda: (1, 2)
        return k

    def test_what_is_not_arx_is_not_waited_for_and_is_said(self):
        k = self.keeper()
        whys = {"/b/arx-sec-1": None, "/b/arx-sec-2": "foreign l_open"}
        with mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: whys[p]), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "arx"):
            self.assertEqual(k._waitable(list(whys)), ["/b/arx-sec-1"])
            self.assertEqual(k._waitable(list(whys)), ["/b/arx-sec-1"])
        self.assertEqual([(e["action"], e["why"], e["waiting"]) for e in k.events],
                         [("self_set_not_arx", "foreign l_open", True)], "una vez")
        got = selfprotect.findings([dict(k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "crit")

    def test_held_alive_by_someone_that_is_not_arx(self):
        k = self.keeper()
        with mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: None), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "other"):
            self.assertEqual(k._waitable(["/b/arx-sec-1"]), [])
        self.assertEqual(k.events[0]["why"], "held by a process that is not Arx")

    def test_nobody_alive_it_is_as_before(self):
        k = self.keeper()
        for holder in ("none", "unknown", "arx"):
            with mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: None), \
                    mock.patch.object(selfprotect, "_set_holder", lambda p: holder):
                self.assertEqual(k._waitable(["/b/arx-sec-1"]), ["/b/arx-sec-1"], holder)


class TheGateMakesItsOwnInstead(unittest.TestCase):
    """_establish_secrets: con un conjunto ocupado que no es de Arx, no espera: crea el suyo (y lo dice)."""

    def gate_with(self, why):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events, k.sec, k._handover, k.totp_inode = [], None, None, None
        k._me = lambda: (1, 2)
        k.creating = lambda: contextlib.nullcontext()
        k._load_held = lambda: None
        k._record_set = lambda sec=None: True
        k._record_intent = lambda name: True
        k._intent_for_wait = lambda: None
        k.auth = {}
        made = []
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_set_orphan", lambda p: None), \
                mock.patch.object(selfprotect, "_drop_unlocked", lambda: None), \
                mock.patch.object(selfprotect, "_totp_ident", lambda: None), \
                mock.patch.object(selfprotect, "set_foreign_why", lambda path, registered=False: why), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "arx"), \
                mock.patch.object(bpflsm.SecretGuard, "create",
                                  lambda me, pin=True, name=None: made.append(me) or mock.Mock(path=SET + "0")):
            k._establish_secrets()
        return k, made

    def test_arx_held_by_its_guardian_is_waited_for(self):
        with mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None):
            k, made = self.gate_with(None)
        self.assertEqual((made, k.sec_state), ([], "waiting"))

    def test_not_arx_it_makes_its_own(self):
        k, made = self.gate_with("foreign l_open")
        self.assertEqual((len(made), k.sec_state), (1, "kernel"))
        self.assertEqual(k.events[0]["action"], "self_set_not_arx")


class WhoHoldsItForArx(unittest.TestCase):
    def held(self, role, units=None, ambiguous=False, alive=True):
        tgid = {bpflsm.ROLE_GUARD: 500, bpflsm.ROLE_RELAY: 600}.get(role, 700)
        key = bpflsm.who_key(tgid, role, 9)
        units = {"arx.service": {"MainPID": "500", "ActiveState": "active"},
                 selfprotect.RELAY_UNIT: {"MainPID": "600", "ActiveState": "active"}} if units is None else units
        with mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 5), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: {key: b"\1\0\0\0"}), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 9) if alive else None), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, keys: units.get(unit, {})), \
                mock.patch.dict(selfprotect._ambiguous, {"arx.service": [1, 2]} if ambiguous else {}, clear=True):
            return selfprotect._set_holder("/b/arx-sec-1")

    def test_the_guardian_or_the_relay(self):
        self.assertEqual(self.held(bpflsm.ROLE_GUARD), "arx")
        self.assertEqual(self.held(bpflsm.ROLE_RELAY), "arx")

    def test_someone_systemd_says_is_not_them(self):
        other = {"arx.service": {"MainPID": "501", "ActiveState": "active"},
                 selfprotect.RELAY_UNIT: {"MainPID": "0", "ActiveState": "inactive"}}
        self.assertEqual(self.held(bpflsm.ROLE_GUARD, units=other), "other")
        self.assertEqual(self.held(bpflsm.ROLE_RELAY, units=other), "other")
        self.assertEqual(self.held(bpflsm.ROLE_GATE), "other", "un gate vivo que no es el de la unidad")

    def test_without_an_answer_from_systemd_it_waits_as_before(self):
        self.assertEqual(self.held(bpflsm.ROLE_RELAY, units={}), "unknown")
        self.assertEqual(self.held(bpflsm.ROLE_GUARD, ambiguous=True), "unknown")
        self.assertEqual(self.held(bpflsm.ROLE_GUARD, alive=False), "none")


class TheForeignCheckFromThisProcess(unittest.TestCase):
    def why(self, shape=None, who_opens=False, registered=False):
        def obj_get(path, flags=0):
            if who_opens:
                return 7
            raise bpflsm.BpfError(selfprotect.errno.EPERM, "Operation not permitted")
        selfprotect._shape_cache.clear()
        with mock.patch.object(selfprotect.os, "stat", lambda p: os.stat_result((0, 42) + (0,) * 8)), \
                mock.patch.object(bpflsm, "set_shape_why", lambda path: shape), \
                mock.patch.object(bpflsm, "obj_get", obj_get), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            return selfprotect.set_foreign_why(SET, registered=registered)

    def test_shape_and_kernel(self):
        self.assertIsNone(self.why())
        self.assertEqual(self.why(shape="foreign l_open"), "foreign l_open")
        self.assertEqual(self.why(who_opens=True), "gives its maps to who is not registered")
        self.assertIsNone(self.why(who_opens=True, registered=True), "el guardián, registrado, lo prueba con un hijo")

    def test_the_guardian_checks_the_shape_before_handing_it(self):
        handed = []
        with mock.patch.object(selfprotect, "_main_pid", lambda u: 600), \
                mock.patch.object(selfprotect, "_stat", lambda p: (1, 4000)), \
                mock.patch.object(selfprotect, "unit_foreign", lambda u: ([], [])), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda pid: None), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 50), \
                mock.patch.object(selfprotect, "probe_outsider", lambda path: None), \
                mock.patch.object(selfprotect, "set_foreign_why", lambda path, registered=False: "foreign l_open"), \
                mock.patch.object(selfprotect, "hand_set", lambda *a, **kw: handed.append(a) or {"ok": True}), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect, "_relay_holding", lambda: None), \
                mock.patch.object(selfprotect, "_guard_registered", lambda path: True):
            self.assertEqual(selfprotect._try_handover_locked({"started": 5.0}), "no-set")
        self.assertEqual(handed, [])

    def test_set_not_arx_also_looks_at_the_programs(self):
        with mock.patch.object(bpflsm, "obj_get", lambda p, f=0: (_ for _ in ()).throw(
                bpflsm.BpfError(selfprotect.errno.EPERM, "x")) if p.endswith("/who") and not f else 9), \
                mock.patch.object(selfprotect, "_guarded_idents", lambda: []), \
                mock.patch.object(selfprotect, "_set_shape_why", lambda path, who_ino=None: "foreign l_map"):
            self.assertEqual(selfprotect.set_not_arx(SET, registered=False), "foreign l_map")


class TheRelayKeepsThePlaceToo(unittest.TestCase):
    def test_the_guardian_puts_it_in_lead(self):
        put = []
        with mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 77 if p.endswith("/lead") else 0), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: put.append((fd, k, v))), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            selfprotect._put_lead(SET, bpflsm.LEAD_RELAY, b"K" * 16)
        self.assertEqual(put, [(77, struct.pack("<I", bpflsm.LEAD_RELAY), b"K" * 16)])
        with mock.patch.object(bpflsm, "obj_get", lambda p, f=0: (_ for _ in ()).throw(OSError(2, "x"))):
            selfprotect._put_lead(SET, bpflsm.LEAD_RELAY, b"K" * 16)     # un conjunto de antes: nada

    def test_where_the_relay_is_registered(self):
        import inspect
        src = inspect.getsource(selfprotect._start_relay)
        self.assertIn("_put_lead(path, bpflsm.LEAD_RELAY, key)", src)


class WhatTheRelayCgroupGets(unittest.TestCase):
    """Lo negado sobre un fichero del cgroup del relevo (lo pone en «files» mientras sujeta el conjunto) es tocar su
    cgroup, no leer los secretos; de pid 1 (systemd aplicando otra vez lo de su unidad), informativo."""

    def test_the_gate_remembers_them_when_it_adopts(self):
        with mock.patch.object(selfprotect, "_cg_stat", lambda p, ns=True: os.stat_result((0, 0, 77) + (0,) * 7)), \
                mock.patch.object(bpflsm, "kernel_dev", lambda d: d * 10):
            self.assertEqual(selfprotect._cgroup_inodes({(770, 5, 0), (770, 6, 1), (9, 7, 0)}), {5, 6})

    def poll(self, target, sender=1):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sg, k.mg, k.kc = None, None, None
        k.lock, k.events = __import__("threading").Lock(), []
        k._relay_cg = {5}
        k.sec = mock.Mock(lost=0)
        k.sec.attempts = lambda: [{"sender": sender, "sig": bpflsm.SECRET_MARK, "n": 2, "target": target,
                                   "comm": "systemd", "uid": 0}]
        with mock.patch.object(selfprotect, "_main_pid", lambda u, now=None: None), \
                mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/lib/systemd/systemd"), \
                mock.patch.object(selfprotect, "_exe_ident", lambda pid, exe: None):
            got = [e for e in k.poll() if e["action"] in ("self_denied", selfprotect.USUAL_ACTION)]
        return got[0]

    def test_on_its_cgroup_it_is_the_cgroup(self):
        e = self.poll(5)
        self.assertEqual((e["sig"], e.get("relay_cg")), (bpflsm.CG_MARK, True))
        got = selfprotect.findings([dict(e, at=1.0)])
        self.assertEqual(got[0]["sev"], "info")
        e = self.poll(5, sender=4444)
        self.assertEqual(selfprotect.findings([dict(e, at=1.0)])[0]["sev"], "crit", "otro que no es pid 1")

    def test_the_secrets_file_is_still_the_secrets(self):
        e = self.poll(6)
        self.assertEqual(e["sig"], bpflsm.SECRET_MARK)
        self.assertNotIn("relay_cg", e)


class WhatTheKernelStoppedIsSaid(unittest.TestCase):
    def test_a_name_of_the_sets(self):
        got = selfprotect.findings([{"at": 1.0, "action": "self_denied", "sender": 66, "comm": "mkdir", "exe": "/x",
                                     "uid": 0, "sig": bpflsm.ROOT_MARK, "n": 1, "target": 1}])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("bpffs", got[0]["detail"])


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class _Who:
    """El «who» de un conjunto en un núcleo de mentira: quién está registrado, y si a este proceso le da descriptor
    para escribir (solo al registrado, como el de Arx; o a cualquiera, como uno ajeno)."""

    def __init__(self, me, registered=False, writable_to_anyone=False):
        self.key = bpflsm.who_key(me[0], bpflsm.ROLE_GATE, me[1])
        self.registered, self.anyone = registered, writable_to_anyone

    def obj_get(self, path, flags=0):
        if flags & bpflsm.BPF_F_RDONLY:
            return 50
        if self.registered or self.anyone:
            return 51
        raise OSError(1, "EPERM")

    def map_items(self, fd, ks, vs, limit=0):
        return {self.key: b"\1\0\0\0"} if self.registered else {}


class WhileItIsBeingHandedOver(unittest.TestCase):
    """Lab de soft-reboot: el guardián (o el relevo) registra al gate entre secrets_probe y secrets_handover. Una vuelta
    del gate en medio no lo da por ajeno ni hace otro: registrado antes o después de la comprobación, se espera."""
    SET = "/sys/fs/bpf/arx-sec-41"
    ME = (300, 9)

    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events, k.sec, k._handover, k.totp_inode = [], None, None, None
        k._me = lambda: self.ME
        k.creating = lambda: contextlib.nullcontext()
        k._load_held = lambda: None
        k._record_set = lambda sec=None: True
        k._record_intent = lambda name: True
        k._intent_for_wait = lambda: None
        k._mark_made = lambda sec: None
        k.auth = {}
        return k

    def waitable(self, who, k=None):
        k = k or self.keeper()
        with mock.patch.object(bpflsm, "obj_get", who.obj_get), \
                mock.patch.object(bpflsm, "map_items", who.map_items), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect, "_set_shape_why", lambda path, who_ino=None: None), \
                mock.patch.object(selfprotect.os, "stat", lambda p: mock.Mock(st_ino=7)), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "arx"), \
                mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None):
            return k._waitable([self.SET]), k

    def test_registered_before_the_check(self):
        got, k = self.waitable(_Who(self.ME, registered=True))
        self.assertEqual((got, k.events), ([self.SET], []))

    def test_registered_after_the_check(self):
        got, k = self.waitable(_Who(self.ME, registered=False))
        self.assertEqual((got, k.events), ([self.SET], []))

    def test_a_set_that_gives_its_who_to_anyone_is_still_said(self):
        got, k = self.waitable(_Who(self.ME, registered=False, writable_to_anyone=True))
        self.assertEqual(got, [])
        self.assertEqual(k.events[0]["why"], "gives its maps to who is not registered")

    def test_registered_in_the_middle_it_waits_and_makes_no_other(self):
        k, made = self.keeper(), []
        who = _Who(self.ME, registered=True)
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [self.SET]), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_set_orphan", lambda p: None), \
                mock.patch.object(selfprotect, "_drop_unlocked", lambda: None), \
                mock.patch.object(bpflsm.SecretGuard, "create", lambda me, pin=True, name=None: made.append(me)):
            self.waitable(who, k)
            got, k = self.waitable(who, k)
            with mock.patch.object(bpflsm, "obj_get", who.obj_get), \
                    mock.patch.object(bpflsm, "map_items", who.map_items), \
                    mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                    mock.patch.object(selfprotect, "_set_shape_why", lambda path, who_ino=None: None), \
                    mock.patch.object(selfprotect.os, "stat", lambda p: mock.Mock(st_ino=7)), \
                    mock.patch.object(selfprotect, "_set_holder", lambda p: "arx"), \
                    mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None):
                k._establish_secrets()
        self.assertEqual((made, k.sec_state, k.events), ([], "waiting", []))

    def test_who_is_read_with_a_read_only_descriptor(self):
        who = _Who(self.ME, registered=True)
        with mock.patch.object(bpflsm, "obj_get", who.obj_get), \
                mock.patch.object(bpflsm, "map_items", who.map_items), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            self.assertTrue(selfprotect._gate_in_who(self.SET, self.ME))
            self.assertFalse(selfprotect._gate_in_who(self.SET, (self.ME[0], self.ME[1] + 1)), "otro nacimiento")
        with mock.patch.object(bpflsm, "obj_get", mock.Mock(side_effect=OSError(2, "ENOENT"))):
            self.assertFalse(selfprotect._gate_in_who(self.SET, self.ME))


class AFailureThatPassesIsNotAVerdict(unittest.TestCase):
    """Lab de soft-reboot: lo que no se pudo mirar ahora no se recuerda un minuto; se vuelve a mirar pronto, cada vez
    algo más tarde, y lo firme sí se recuerda."""
    SET = "/sys/fs/bpf/arx-sec-42"

    def setUp(self):
        self.clock = _Clock()
        selfprotect._shape_cache.clear()
        selfprotect._probe_cache.clear()
        self.addCleanup(selfprotect._shape_cache.clear)
        self.addCleanup(selfprotect._probe_cache.clear)

    def shape(self, answers):
        calls = []

        def ask(path):
            calls.append(path)
            a = answers.pop(0)
            if isinstance(a, BaseException):
                raise a
            return a
        return ask, calls

    def test_a_doubt_is_looked_at_again_soon_and_later_each_time(self):
        ask, calls = self.shape(["unsure: ids", "unsure: ids", "unsure: ids", None])
        with mock.patch.object(bpflsm, "set_shape_why", ask), \
                mock.patch.object(selfprotect.time, "monotonic", self.clock):
            self.assertTrue(selfprotect.unsure(selfprotect._set_shape_why(self.SET, 7)))
            self.clock.t += 0.5
            selfprotect._set_shape_why(self.SET, 7)
            self.assertEqual(len(calls), 1, "dentro de su primera espera")
            self.clock.t += selfprotect.UNSURE_FIRST_S
            selfprotect._set_shape_why(self.SET, 7)
            self.assertEqual(len(calls), 2)
            self.clock.t += selfprotect.UNSURE_FIRST_S + 0.1
            selfprotect._set_shape_why(self.SET, 7)
            self.assertEqual(len(calls), 2, "la segunda espera es el doble")
            self.clock.t += selfprotect.UNSURE_FIRST_S
            selfprotect._set_shape_why(self.SET, 7)
            self.assertEqual(len(calls), 3)
            self.clock.t += selfprotect.UNSURE_MAX_S
            self.assertIsNone(selfprotect._set_shape_why(self.SET, 7))
            self.clock.t += selfprotect._SHAPE_CACHE_S - 1
            self.assertIsNone(selfprotect._set_shape_why(self.SET, 7))
        self.assertEqual(len(calls), 4, "lo firme se recuerda su minuto")

    def test_a_firm_no_is_remembered(self):
        ask, calls = self.shape(["foreign l_open", None])
        with mock.patch.object(bpflsm, "set_shape_why", ask), \
                mock.patch.object(selfprotect.time, "monotonic", self.clock):
            self.assertEqual(selfprotect._set_shape_why(self.SET, 7), "foreign l_open")
            self.clock.t += selfprotect._SHAPE_CACHE_S - 1
            self.assertEqual(selfprotect._set_shape_why(self.SET, 7), "foreign l_open")
        self.assertEqual(len(calls), 1)

    def test_what_could_not_be_opened_is_a_doubt(self):
        ask, _calls = self.shape([OSError(12, "ENOMEM")])
        with mock.patch.object(bpflsm, "set_shape_why", ask):
            self.assertTrue(selfprotect.unsure(selfprotect._set_shape_why(self.SET, 7)))

    def probe(self, run):
        from arx import memo
        if getattr(self, "memo", None) is None:   # la caché de la prueba, con su reloj
            real = selfprotect._probe_cache
            self.memo = memo.Memo(ttl=real.ttl, retry=real.retry, retry_max=real.retry_max, clock=self.clock)
        with mock.patch.object(selfprotect.os, "stat", lambda p: mock.Mock(st_ino=7)), \
                mock.patch.object(selfprotect.runcmd, "run", run), \
                mock.patch.object(selfprotect, "_guarded_idents", lambda: []), \
                mock.patch.object(selfprotect, "_probe_cache", self.memo), \
                mock.patch.object(selfprotect, "_probe_pids", []), \
                mock.patch.object(selfprotect.time, "monotonic", self.clock):
            return selfprotect.probe_outsider(self.SET)

    def test_a_probe_that_did_not_finish_is_tried_again_soon(self):
        runs = []

        def slow(*a, **kw):
            runs.append(1)
            raise subprocess.TimeoutExpired("probe", 10)
        self.memo = None
        self.assertTrue(selfprotect.unsure(self.probe(slow)))
        self.clock.t += self.memo.retry + 0.1
        self.assertTrue(selfprotect.unsure(self.probe(slow)))
        self.assertEqual(len(runs), 2, "no se recuerda un minuto")
        ok = mock.Mock(returncode=selfprotect.errno.EPERM, stdout=b"123\n")
        self.clock.t += self.memo.retry_max
        self.assertIsNone(self.probe(lambda *a, **kw: ok))
        self.clock.t += 1
        self.assertIsNone(self.probe(slow), "lo firme, recordado")
        self.assertEqual(len(runs), 2)

    def test_the_gate_waits_while_in_doubt_and_says_nothing(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k._me = __import__("threading").Lock(), [], lambda: (1, 2)
        with mock.patch.object(selfprotect, "_gate_in_who", lambda p, me: False), \
                mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: "unsure: ids"):
            self.assertEqual(k._waitable([self.SET]), [self.SET])
        self.assertEqual(k.events, [])

    def test_the_kernel_side_tells_a_doubt_from_a_no(self):
        def btf_ok(*a, **kw):
            return mock.mock_open(read_data=b"")(*a, **kw)
        with mock.patch.object(bpflsm, "sec_offsets", lambda btf: {"x": 1}), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch("builtins.open", btf_ok):
            with mock.patch.object(bpflsm, "obj_get", mock.Mock(side_effect=bpflsm.BpfError(12, "ENOMEM"))):
                self.assertEqual(bpflsm.set_shape_why(self.SET), "unsure: ids")
            with mock.patch.object(bpflsm, "obj_get", mock.Mock(side_effect=bpflsm.BpfError(2, "ENOENT"))):
                self.assertEqual(bpflsm.set_shape_why(self.SET), "ids")
        with mock.patch("builtins.open", mock.Mock(side_effect=OSError(5, "EIO"))):
            self.assertEqual(bpflsm.set_shape_why(self.SET), "unsure: btf")

    def test_a_program_not_shown_by_its_id_is_a_doubt(self):
        """Su enlace está abierto, así que existe: se vuelve a mirar en vez de recordar que no es de Arx."""
        for num, want in ((errno.ENOENT, "unsure: l_open"), (errno.EPERM, "foreign l_open"), (errno.EINVAL, "foreign l_open")):
            k = _ShapeKernel(self)
            shown = k.link_program

            def link_program(lfd, num=num, k=k, shown=shown):
                if k.fds[lfd][1] == "l_open":
                    raise bpflsm.BpfError(num, "x")
                return shown(lfd)
            k.link_program = link_program
            self.assertEqual(k.run(), want)



class TheRecordedSetOnly(unittest.TestCase):
    """P1 (rev-pinancla): quién sujeta un conjunto se lee de su propio «who», que escribe quien lo hizo. Se espera, se
    pasa y se toma solo el que anotó el gate de este arranque; y el gate lo anota antes de guardar nada en él."""
    SET = "/sys/fs/bpf/arx-sec-44"
    REC = {"name": "arx-sec-44", "ids": {"who": 5}, "boot": "b1"}

    def keeper(self, rec=None, seal="ok"):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k._me = __import__("threading").Lock(), [], lambda: (1, 2)
        k.auth, k.auth_seal, k._auth_recheck = ({"set": rec} if rec else {}), seal, None
        return k

    def test_the_gate_waits_only_for_the_recorded_one(self):
        for holder in ("arx",):
            for rec, ids, waited in ((self.REC, {"who": 5}, True), (self.REC, {"who": 50}, False), (None, {}, False)):
                k = self.keeper(rec)
                with mock.patch.object(selfprotect, "_gate_in_who", lambda p, me: False), \
                        mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: None), \
                        mock.patch.object(selfprotect, "_set_holder", lambda p, h=holder: h), \
                        mock.patch.object(selfprotect, "set_ids", lambda p, i=ids: i), \
                        mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
                    got = k._waitable([self.SET])
                self.assertEqual(got == [self.SET], waited, (holder, rec, ids))
                self.assertEqual(bool(k.events), not waited)

    def test_nobody_alive_or_no_answer_from_systemd_is_waited_for_as_before(self):
        for holder in ("none", "unknown"):
            k = self.keeper(None)
            with mock.patch.object(selfprotect, "_gate_in_who", lambda p, me: False), \
                    mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: None), \
                    mock.patch.object(selfprotect, "_set_holder", lambda p, h=holder: h):
                self.assertEqual(k._waitable([self.SET]), [self.SET], holder)

    def test_a_forged_state_records_nothing_to_wait_for(self):
        with mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            self.assertEqual(self.keeper(self.REC)._record_for_wait(), self.REC)
            self.assertEqual(self.keeper(self.REC, seal="unavailable")._record_for_wait(), self.REC,
                             "con el TPM tarde, lo del disco, como lo ve el guardián")
            self.assertIsNone(self.keeper(self.REC, seal="forged")._record_for_wait())
            self.assertIsNone(self.keeper(dict(self.REC, boot="b0"))._record_for_wait())

    def test_what_the_waited_set_keeps_from_being_checked_is_read_from_disk(self):
        """El conjunto que se espera cierra la llave con la que se comprueba el estado: se espera por lo anotado en el
        disco, con sello, y no entra en el estado del gate."""
        sealed = {"mac": "x"}
        with mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            for seal, raw, want in (("unavailable", {"tpm": sealed}, self.REC), ("unavailable", {}, None),
                                    ("unavailable", {"tpm": {}}, None), ("forged", {"tpm": sealed}, None),
                                    ("key_lost", {"tpm": sealed}, None)):
                k = self.keeper(None, seal=seal)
                k._auth_recheck = {"set": self.REC, "set_prev": self.REC, "set_intent": self.REC, **raw}
                for got in (k._record_for_wait(), k._prev_for_wait(), k._intent_for_wait()):
                    self.assertEqual(got, want, (seal, raw))
                self.assertEqual(k.auth, {})

    def guardian(self, recorded_why):
        handed = []
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 77), \
                mock.patch.dict(selfprotect._ambiguous, {}, clear=True), \
                mock.patch.dict(selfprotect._forged, {}, clear=True), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: ([], [])), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda gate: None), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: [self.SET]), \
                mock.patch.object(selfprotect, "_guard_registered", lambda p: True), \
                mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 60), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect, "probe_outsider", lambda p: None), \
                mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: None), \
                mock.patch.object(selfprotect, "gate_record", lambda key="set": self.REC if key == "set" else None), \
                mock.patch.object(selfprotect, "recorded_set_ok", lambda p, rec: recorded_why), \
                mock.patch.object(selfprotect, "_handover_origins", lambda: {}), \
                mock.patch.object(selfprotect, "_relay_holding", lambda: None), \
                mock.patch.object(selfprotect, "hand_set",
                                  lambda path, who, gate, extra=None: handed.append(path) or {"ok": True}):
            return selfprotect._try_handover_locked({"started": 1.0}), handed

    def test_the_guardian_hands_over_only_the_recorded_one(self):
        self.assertEqual(self.guardian(None), (None, [self.SET]))
        self.assertEqual(self.guardian("not the recorded set"), ("no-set", []))

    def adopted(self, rec, seal="ok", ids=None, unchecked=False):
        k = self.keeper(rec, seal)
        k._auth_recheck = object() if unchecked else None
        sec = mock.Mock(path=self.SET, pinned=True)
        k.sec, k.sec_state, k._adopt_unverified = sec, "kernel", True
        k._record_set = mock.Mock()
        with mock.patch.object(selfprotect, "set_ids", lambda p: ids if ids is not None else {"who": 5}), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            k._check_adopted()
        return k, sec

    def test_once_its_state_is_checked_the_gate_compares_what_it_was_handed(self):
        k, sec = self.adopted(self.REC)
        self.assertIs(k.sec, sec)
        k._record_set.assert_called_once_with()
        self.assertFalse(k._adopt_unverified)

    def test_one_that_is_not_the_recorded_is_let_go_and_said(self):
        k, sec = self.adopted(self.REC, ids={"who": 50})
        self.assertIsNone(k.sec)
        self.assertEqual(k.sec_state, "waiting")
        sec.vacate.assert_called_once_with((1, bpflsm.ROLE_GATE, 2))
        sec.close.assert_called_once_with()
        k._record_set.assert_not_called()
        self.assertEqual(k.events[0]["action"], "self_set_not_recorded")
        got = selfprotect.findings([dict(k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("arx-sec-44", got[0]["detail"])

    def test_while_unchecked_it_waits_and_with_a_state_it_cannot_believe_it_keeps_it(self):
        k, sec = self.adopted(self.REC, ids={"who": 50}, unchecked=True)
        self.assertTrue(k._adopt_unverified)
        self.assertIs(k.sec, sec)
        k, sec = self.adopted(self.REC, seal="key_lost", ids={"who": 50})
        self.assertIs(k.sec, sec, "sin estado que creer, vale lo que comprobó el guardián")

    def test_what_it_was_handed_is_not_recorded_before_the_comparison(self):
        k = self.keeper(self.REC)
        k.sec, k._adopt_unverified = mock.Mock(path=self.SET, pinned=True), True
        k._persist_auth = mock.Mock()
        with mock.patch.object(selfprotect, "set_ids", lambda p: {"who": 50}), \
                mock.patch.object(selfprotect, "gate_record", lambda: None), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            k._record_set()
            k._persist_auth.assert_not_called()
            k._adopt_unverified = False
            k._record_set()
        k._persist_auth.assert_called_once_with(now=True)

    def test_a_new_set_is_recorded_before_it_guards_anything(self):
        k = self.keeper(None)
        k.sec, k._handover, k.totp_inode = None, None, (5, 42)
        k.creating = lambda: contextlib.nullcontext()
        k._load_held = lambda: None
        k._totp_guard_key = lambda: (5, 42, 7)
        k._extra_guard = lambda: set()
        order = []
        guard = mock.Mock(path=self.SET, pinned=True)
        guard.set_files.side_effect = lambda files, gen=None: order.append("files")
        k._record_set = lambda sec=None: order.append("record") or True
        k._record_intent = lambda name: order.append(("intent", name)) or True
        k._mark_made = lambda sec: None

        def create(me, pin=True, name=None):
            order.append(("create", name, pin))
            return guard
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: []), \
                mock.patch.object(selfprotect, "_drop_unlocked", lambda: None), \
                mock.patch.object(bpflsm.SecretGuard, "create", create):
            k._establish_secrets()
        name = order[0][1]
        self.assertEqual(order[:4], [("intent", name), ("create", name, True), "record", "files"],
                         "su nombre anotado, el conjunto con ese nombre, anotado del todo, y solo entonces lo que guarda")

    def new_pinned(self, *results):
        k = self.keeper(None)
        k.creating = lambda: contextlib.nullcontext()
        noted, tried = [], []
        k._record_intent = lambda name: noted.append(name) or True
        k._record_set = lambda sec=None: True
        k._mark_made = lambda sec: None

        def create(me, name=None):
            tried.append(name)
            got = results[len(tried) - 1]
            if isinstance(got, Exception):
                raise got
            return got
        with mock.patch.object(bpflsm.SecretGuard, "create", create):
            out = k._new_pinned((1, 2))
        self.assertEqual(noted, tried)                       # cada nombre, anotado antes de usarlo
        self.assertEqual(len(set(tried)), len(tried))
        return out, len(tried)

    def test_a_name_that_is_taken_is_left_and_another_one_is_used(self):
        taken, new = FileExistsError(errno.EEXIST, "File exists"), mock.Mock(path=self.SET)
        self.assertEqual(self.new_pinned(taken, new), ((new, None), 2))
        (got, why), n = self.new_pinned(taken, taken)
        self.assertEqual((got, n), (None, 2))
        self.assertIn("FileExistsError", why)
        (got, why), n = self.new_pinned(PermissionError(errno.EPERM, "no"))      # lo demás, como antes: a la siguiente
        self.assertEqual((got, n), (None, 1))


class WhatIsInTheKernelAndNotInSight(unittest.TestCase):
    """P3 (rev-pinancla): un bpffs tapado por otro montaje, o un conjunto que sigue cargado sin directorio a la vista,
    cuenta como «había uno» al arrancar y se dice en crítico. No se arregla negando montajes."""

    def mountinfo(self, *mounts):
        """(id, padre, sitio, tipo[, dispositivo]) de cada montaje, en el orden de /proc/self/mountinfo."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        path = os.path.join(tmp, "mountinfo")
        with open(path, "w") as f:
            for m in mounts:
                mid, parent, point, fstype = m[:4]
                dev = m[4] if len(m) > 4 else f"0:{mid}"
                f.write(f"{mid} {parent} {dev} / {point} rw,relatime shared:{mid} - {fstype} {fstype} rw\n")
        return path

    def test_a_bpffs_covered_by_a_later_mount(self):
        cov = bpflsm.pin_root_covered
        host = [(20, 1, "/sys", "sysfs"), (21, 20, "/sys/fs/bpf", "bpf"), (22, 20, "/sys/fs/cgroup", "cgroup2")]
        self.assertFalse(cov("/sys/fs/bpf", self.mountinfo(*host), visible=True))
        self.assertTrue(cov("/sys/fs/bpf", self.mountinfo(*host, (40, 21, "/sys/fs/bpf", "tmpfs")), visible=False),
                        "otra cosa encima, en el mismo sitio")
        self.assertTrue(cov("/sys/fs/bpf", self.mountinfo(*host, (40, 21, "/sys/fs/bpf", "bpf")), visible=True),
                        "otro bpffs encima: el de debajo no se ve aunque lo de arriba sea bpffs")
        self.assertFalse(cov("/sys/fs/bpf", self.mountinfo(*host, (40, 21, "/sys/fs/bpf", "bpf", "0:21")), visible=True),
                         "el mismo bpffs otra vez encima (un bind de sí mismo) no tapa nada")
        self.assertTrue(cov("/sys/fs/bpf", self.mountinfo(*host, (41, 20, "/sys/fs", "tmpfs")), visible=False),
                        "encima de un padre")
        self.assertFalse(cov("/sys/fs/bpf", self.mountinfo((20, 1, "/sys", "sysfs")), visible=False),
                         "sin bpffs: nada que tapar (se dice aparte)")
        self.assertFalse(cov("/sys/fs/bpf", "/nonexistent/mountinfo"))

    @unittest.skipUnless(getattr(os, "O_PATH", 0), "O_PATH: Linux")
    def test_a_bpffs_that_cannot_be_read_is_still_a_bpffs(self):
        """systemd monta /sys/fs/bpf 0700: quien no es root no lo lee, y no por eso está tapado."""
        from arx import cgroupfs
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        root = os.path.join(d, "bpf")
        os.mkdir(root, 0)
        self.addCleanup(os.chmod, root, 0o700)
        info = self.mountinfo((20, 1, "/", "ext4"), (21, 20, root, "bpf"))
        with mock.patch.object(cgroupfs, "fstype", lambda fd: bpflsm.BPF_FS_MAGIC):
            self.assertIs(bpflsm.pin_root_ok(root), True)
            self.assertFalse(bpflsm.pin_root_covered(root, info))
        self.assertIs(bpflsm.pin_root_ok(root), False, "control: lo que se ve ahí no es un bpffs")
        self.assertTrue(bpflsm.pin_root_covered(root, info))

    def test_what_systemd_does_in_a_service_is_not_covering(self):
        """El espacio de montajes del gate: /sys otra vez (de solo lectura) con sus submontajes, y /sys/fs/bpf encima,
        de escritura. Lo que se ve sigue siendo un bpffs y ninguno está sobre otro: ningún crítico en cada arranque."""
        ns = [(300, 1, "/sys", "sysfs", "0:22"), (301, 300, "/sys/fs/bpf", "bpf", "0:30"),
              (302, 300, "/sys/fs/cgroup", "cgroup2", "0:27"),
              (310, 300, "/sys", "sysfs", "0:22"), (311, 310, "/sys/fs/bpf", "bpf", "0:30"),
              (312, 310, "/sys/fs/cgroup", "cgroup2", "0:27"),
              (320, 311, "/sys/fs/bpf", "bpf", "0:30")]          # ReadWritePaths: el mismo bpffs otra vez, encima
        self.assertFalse(bpflsm.pin_root_covered("/sys/fs/bpf", self.mountinfo(*ns), visible=True))
        other = ns[:6] + [(320, 311, "/sys/fs/bpf", "bpf", "0:99")]
        self.assertTrue(bpflsm.pin_root_covered("/sys/fs/bpf", self.mountinfo(*other), visible=True),
                        "control: otro bpffs encima del de su sitio, sí")

    def test_the_programs_of_the_sets_loaded_in_the_kernel(self):
        progs = {5: (b"arx_sec_open", [11, 12]), 6: (b"arx_sec_kill", [11]), 9: (b"arx_sec_open", [21, 22])}
        ids = sorted(progs)

        def next_id(cmd, cur):
            later = [i for i in ids if i > cur]
            return later[0] if later else None

        def info(fd, size=88):
            buf = bytearray(size)
            buf[64:64 + len(progs[fd][0])] = progs[fd][0]
            return bytes(buf)
        with mock.patch.object(bpflsm, "next_id", next_id), \
                mock.patch.object(bpflsm, "_sys", lambda cmd, attr: struct.unpack_from("<I", attr, 0)[0]), \
                mock.patch.object(bpflsm, "obj_info", info), \
                mock.patch.object(bpflsm, "prog_map_ids", lambda fd, limit=16: progs[fd][1]), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None):
            self.assertEqual(bpflsm.sec_programs_loaded(), [[11, 12], [21, 22]])
        with mock.patch.object(bpflsm, "next_id", mock.Mock(side_effect=bpflsm.BpfError(22, "EINVAL"))):
            self.assertIsNone(bpflsm.sec_programs_loaded(), "un núcleo que no enumera")

    def out_of_sight(self, loaded, visible, own=(), tries=4):
        answers = list(loaded)
        with mock.patch.object(bpflsm, "sec_programs_loaded", lambda: answers.pop(0) if len(answers) > 1 else answers[0]), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(visible)), \
                mock.patch.object(selfprotect, "set_ids", lambda p: visible[p]), \
                mock.patch.object(selfprotect.time, "sleep", lambda s: None):
            return selfprotect.sets_out_of_sight(own_ids=own, tries=tries)

    def test_a_set_with_no_directory_in_sight(self):
        vis = {"/sys/fs/bpf/arx-sec-1": {"who": 11, "files": 12}}
        self.assertEqual(self.out_of_sight([[[11, 12], [21, 22]]], vis), [[21, 22]])
        self.assertEqual(self.out_of_sight([[[11, 12], [21, 22]]], vis, own=(21,)), [], "el propio, sin fijar")
        self.assertEqual(self.out_of_sight([[[11, 12]]], vis), [])
        self.assertEqual(self.out_of_sight([None], vis), [])

    def test_one_just_taken_away_is_not_counted(self):
        vis = {"/sys/fs/bpf/arx-sec-1": {"who": 11}}
        self.assertEqual(self.out_of_sight([[[11], [21]], [[11], [21]], [[11]]], vis), [],
                         "seguía cargado unos segundos y se fue")
        self.assertEqual(self.out_of_sight([[[11], [21]]] * 4, vis), [[21]])

    def test_at_start_it_is_not_a_first_time(self):
        from arx import tpmseal
        for hidden, want in ((False, "empty"), (True, "gone")):
            told = dict(selfprotect._sight_told)
            self.addCleanup(selfprotect._sight_told.update, told)
            with mock.patch.object(tpmseal, "state_missing", lambda name: "empty"), \
                    mock.patch.object(tpmseal, "available", lambda: False), \
                    mock.patch.object(selfprotect, "_state_traces", lambda: False), \
                    mock.patch.object(selfprotect, "_sets_present", lambda: False), \
                    mock.patch.object(bpflsm, "pin_root_covered", lambda root=None: False), \
                    mock.patch.object(selfprotect, "sets_out_of_sight", lambda **kw: [[21]] if hidden else []):
                self.assertEqual(selfprotect._missing_verdict_raw(), want, hidden)
            self.assertEqual(selfprotect._sight_told["start"], "hidden" if hidden else None)
            selfprotect._sight_told["start"] = None

    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events = __import__("threading").Lock(), []
        k.sec = mock.Mock(ids={"who": 11})
        return k

    def sight(self, k, clock, hidden, covered=False, root_ok=True):
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock), \
                mock.patch.object(bpflsm, "pin_root_covered", lambda root=None: covered), \
                mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: root_ok), \
                mock.patch.object(selfprotect.os.path, "isdir", lambda p: True), \
                mock.patch.object(selfprotect, "sets_out_of_sight", lambda own_ids=(), tries=4: hidden):
            k._sight_check()

    def test_the_gate_says_it_when_it_stays_two_passes(self):
        k = self.keeper()
        self.sight(k, 1000.0, [[21]])
        self.assertEqual(k.events, [], "una vez: puede ser uno recién quitado")
        self.sight(k, 1010.0, [[21]])
        self.assertEqual(k.events, [], "antes de SIGHT_EVERY_S no se mira")
        self.sight(k, 1000.0 + selfprotect.SIGHT_EVERY_S + 1, [[21]])
        self.assertEqual([(e["action"], e["why"]) for e in k.events], [("self_sets_out_of_sight", "hidden")])
        self.sight(k, 1000.0 + 3 * selfprotect.SIGHT_EVERY_S, [[21]])
        self.assertEqual(len(k.events), 1, "una vez por lo visto")
        got = selfprotect.findings([dict(k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("findmnt /sys/fs/bpf", got[0]["why"])

    def test_a_covered_bpffs_and_a_missing_one_are_said(self):
        k = self.keeper()
        self.sight(k, 1000.0, [], covered=True)
        self.assertEqual(k.events[0]["why"], "covered")
        k = self.keeper()
        self.sight(k, 1000.0, [], root_ok=False)
        self.assertEqual(k.events[0]["action"], "self_pin_root_not_bpffs")
        self.assertEqual(selfprotect.findings([dict(k.events[0], at=1.0)])[0]["sev"], "high")


class TheGateTriesToPinItAgain(unittest.TestCase):
    """_repin: sin fijar al crearlo (otro guardaba el sitio), se vuelve a intentar con espera creciente y tope; al
    conseguirlo, el nuevo se anota y guarda lo mismo antes de soltar el de ahora, y se dice una vez."""

    def setUp(self):
        self.clock = _Clock()
        self.old = mock.Mock(pinned=False, path=None, files={(1, 2, 3)})
        self.old.episodes.return_value = {(1, 5): (2.0, "ab" * 32)}
        self.old.anchors.return_value = {(5, 0, 7): (3.0, b"x" * 32)}
        self.old.attempts.return_value = [{"sender": 9, "sig": 1, "n": 1, "target": 0}]
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events, k.sec = [], self.old
        k.sec_state = "unpinned (PermissionError: [Errno 1] Operation not permitted)"
        k._me = lambda: (1, 2)
        k.creating = lambda: contextlib.nullcontext()
        self.recorded = []
        k._record_set = lambda sec=None: self.recorded.append(sec) or True
        k._record_intent = lambda name: True
        k.auth = {}
        self.k = k
        self.made = []
        self.results = []

    def create(self, me, pin=True, name=None):
        self.made.append((me, pin))
        r = self.results.pop(0)
        if isinstance(r, BaseException):
            raise r
        return r

    def at(self, t, root_ok=True):
        self.clock.t = 1000.0 + t
        with mock.patch.object(selfprotect.time, "monotonic", self.clock), \
                mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: root_ok), \
                mock.patch.object(bpflsm.SecretGuard, "create", self.create), \
                contextlib.redirect_stdout(io.StringIO()):
            self.k._repin()

    def test_it_waits_more_each_time_and_up_to_a_cap(self):
        self.results = [OSError(1, "EPERM")] * 20
        self.at(0)
        self.assertEqual(self.made, [], "la primera vez solo se apunta")
        self.at(29)
        self.assertEqual(self.made, [])
        self.at(31)
        self.assertEqual(len(self.made), 1)
        self.at(80)
        self.assertEqual(len(self.made), 1, "ahora espera 60 s")
        self.at(92)
        self.assertEqual(len(self.made), 2)
        t = 92
        for _ in range(8):
            t += selfprotect.REPIN_MAX_S + 1
            self.at(t)
        self.assertEqual(self.k._repin_wait, selfprotect.REPIN_MAX_S)
        self.assertIs(self.k.sec, self.old)
        self.assertEqual(self.k.events, [])

    def test_without_bpffs_in_its_place_it_does_not_try(self):
        self.at(0)
        self.at(31, root_ok=False)
        self.at(200, root_ok=None)
        self.assertEqual(self.made, [])

    def test_once_pinned_the_new_guards_the_same_before_the_old_goes(self):
        new = mock.Mock(pinned=True, path="/sys/fs/bpf/arx-sec-88")
        order = []
        new.set_files.side_effect = lambda files, gen=None: order.append("new")
        self.old.close.side_effect = lambda: order.append("old")
        self.results = [new]
        self.at(0)
        self.at(31)
        self.assertIs(self.k.sec, new)
        self.assertEqual(self.k.sec_state, "kernel")
        self.assertEqual(new.set_files.call_args[0][0], {(1, 2, 3)})
        new.episode_put.assert_called_once_with(1, 5, 2.0, "ab" * 32)
        new.anchor_put.assert_any_call(5, 0, 7, 3.0, b"x" * 32)
        self.assertEqual(new.anchor_put.call_args_list[0][0][0], bpflsm.ANCHOR_SET_MADE, "y se anota que lo hizo él")
        self.assertEqual(order, ["new", "old"])
        self.assertEqual(self.recorded[0], new, "anotado antes de que guarde nada")
        self.assertEqual(self.k._attempts_carry, [{"sender": 9, "sig": 1, "n": 1, "target": 0}],
                         "lo negado en el de antes no se pierde")
        self.assertEqual([e["action"] for e in self.k.events], ["self_set_pinned"])
        self.assertIn("Errno 1", self.k.events[0]["why"])
        got = selfprotect.findings([dict(self.k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "info")
        self.assertIn("arx-sec-88", got[0]["detail"])
        self.assertIn("fijado", got[0]["detail"])

    def test_what_is_being_written_aside_stays_held_in_the_new(self):
        new = mock.Mock(pinned=True, path="/sys/fs/bpf/arx-sec-88")
        self.old.files = {(1, 2, 3), (1, 9, 4), (1, 10, 5)}
        self.old.held = {(1, 9, 4): ["keyfiles", (7, 9), False], (1, 10, 5): ["keyfiles", (7, 10), True]}
        self.results = [new]
        self.at(0)
        self.at(31)
        new.carry_held.assert_called_once_with(self.old)
        self.assertEqual(new.set_files.call_args[0][0], {(1, 2, 3)})
        self.assertIn("gen", new.set_files.call_args[1])

    def test_carrying_what_is_held_keeps_its_owner_and_whether_it_settled(self):
        old = bpflsm.SecretGuard(None, {}, {}, True)
        old.held = {(1, 9, 4): ["keyfiles", (7, 9), False], (1, 10, 5): ["keyfiles", (7, 10), True]}
        new = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-88", {"files": 4}, {}, True)
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: None), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: None):
            new.carry_held(old)
            new.set_files({(1, 2, 3)}, gen=new.generation())
        self.assertEqual(new.files, {(1, 2, 3), (1, 9, 4), (1, 10, 5)})
        self.assertEqual(new.held, {(1, 9, 4): ["keyfiles", (7, 9), False], (1, 10, 5): ["keyfiles", (7, 10), True]})

    def test_if_the_new_cannot_take_the_files_it_goes_and_the_old_stays(self):
        new = mock.Mock(pinned=True, path="/sys/fs/bpf/arx-sec-88")
        new.set_files.side_effect = OSError(28, "ENOSPC")
        self.results = [new]
        self.at(0)
        self.at(31)
        self.assertIs(self.k.sec, self.old)
        new.unpin.assert_called_once_with()
        self.old.close.assert_not_called()
        self.assertEqual(self.k.events, [])

    def test_the_keeper_asks_for_it_only_while_unpinned(self):
        k = self.k
        k._repin = mock.Mock()
        k._establish_secrets = mock.Mock()
        k._live_guard = lambda: None
        k.sec = mock.Mock(pinned=True, path=SET)
        k.sec.set_who.side_effect = RuntimeError("stop")
        with self.assertRaises(RuntimeError):
            k._sync_secrets()
        k._repin.assert_not_called()
        k.sec = mock.Mock(pinned=False, path=None)
        k.sec.set_who.side_effect = RuntimeError("stop")
        with self.assertRaises(RuntimeError):
            k._sync_secrets()
        k._repin.assert_called_once_with()


class TheSetsNobodyIsGoingToHandOver(unittest.TestCase):
    A, B = "/sys/fs/bpf/arx-sec-1", "/sys/fs/bpf/arx-sec-2"

    def orphaned(self, holders, shape=None, occupied=None):
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(holders)), \
                mock.patch.object(selfprotect, "_set_shape_why", lambda path, who_ino=None: (shape or {}).get(path)), \
                mock.patch.object(selfprotect, "_set_occupied",
                                  lambda path: path in (holders if occupied is None else occupied)), \
                mock.patch.object(selfprotect, "_set_holder", lambda path: holders[path]):
            return selfprotect.secrets_orphaned()

    def test_occupied_by_the_dead_and_nothing_else(self):
        self.assertEqual(self.orphaned({self.A: "none", self.B: "none"}), [self.A, self.B])

    def test_not_with_one_that_arx_holds_alive_or_that_systemd_does_not_tell(self):
        self.assertEqual(self.orphaned({self.A: "none", self.B: "arx"}), [])
        self.assertEqual(self.orphaned({self.A: "none", self.B: "unknown"}), [])

    def test_only_arx_sets_that_are_occupied(self):
        self.assertEqual(self.orphaned({self.A: "none"}, shape={self.A: "foreign l_open"}), [])
        self.assertEqual(self.orphaned({self.A: "none"}, occupied=()), [])
        self.assertEqual(self.orphaned({self.A: "other"}), [])

    def test_if_it_cannot_be_looked_at_nothing_is_said(self):
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [self.A]), \
                mock.patch.object(selfprotect, "_set_shape_why", mock.Mock(side_effect=RuntimeError("x"))):
            self.assertEqual(selfprotect.secrets_orphaned(), [])


class TheGateLooksForThem(unittest.TestCase):
    """Comparar los programas de un conjunto los carga, y desde una sesión eso pide la ventana: lo mira el gate."""

    def keeper(self, **st):
        k = selfprotect.Keeper({})
        k.sec, k.sec_state, k.totp_wait, k.totp_wait_why = None, "waiting (arx-sec-5)", False, None
        k.__dict__.update(st)
        return k

    def test_while_it_waits_and_now_and_then(self):
        k, clock = self.keeper(), [100.0]
        look = mock.Mock(side_effect=[["/a"], ["/b"]])
        with mock.patch.object(selfprotect, "secrets_orphaned", look), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            k._see_orphans()
            clock[0] += selfprotect.ORPHANS_EVERY_S - 1
            k._see_orphans()
            self.assertEqual((k.orphaned, look.call_count), (["/a"], 1))
            clock[0] += 1
            k._see_orphans()
            self.assertEqual((k.orphaned, look.call_count), (["/b"], 2))
            self.assertEqual(k._orphans_told(), ["/b"])
            clock[0] += 3 * selfprotect.ORPHANS_EVERY_S
            self.assertIsNone(k._orphans_told())             # ya no lo mira nadie: no se da por actual
            k.sec_state = "kernel"
            k._see_orphans()
        self.assertEqual((k.orphaned, look.call_count), (None, 2))

    def test_only_when_another_set_keeps_them(self):
        for st, looks in (({"sec_state": "off"}, 0), ({"sec_state": "error: x"}, 0),
                          ({"sec": mock.Mock(), "sec_state": "kernel", "totp_wait": True, "totp_wait_why": "kernel"}, 1),
                          ({"sec": mock.Mock(), "sec_state": "kernel", "totp_wait": True, "totp_wait_why": "tpm"}, 0)):
            with self.subTest(**{k: str(v) for k, v in st.items()}), \
                    mock.patch.object(selfprotect, "secrets_orphaned", mock.Mock(return_value=[])) as look:
                k = self.keeper(**st)
                k._see_orphans()
                self.assertEqual((look.call_count, k.orphaned), (looks, [] if looks else None))

    def test_what_the_gate_says_is_not_looked_at_again(self):
        look = mock.Mock(return_value=["/mirado"])
        with mock.patch.object(selfprotect, "secrets_orphaned", look):
            self.assertEqual(selfprotect.orphaned_seen({"orphaned": ["/gate"]}), ["/gate"])
            self.assertEqual(selfprotect.orphaned_seen({"orphaned": []}), [])
            look.assert_not_called()
            self.assertEqual(selfprotect.orphaned_seen({"orphaned": None}), ["/mirado"])     # con la protección apagada
            self.assertEqual(selfprotect.orphaned_seen({}), ["/mirado"])                     # un gate de antes


class WhatDoctorSaysOfTheSet(unittest.TestCase):
    def check(self, state, orphaned=(), guard=True):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: {"secrets": state}), \
                mock.patch.object(selfprotect, "secrets_orphaned", lambda: list(orphaned)), \
                mock.patch.object(selfprotect, "guard_running", lambda: guard), \
                mock.patch.object(selfprotect, "guard_fix", lambda: "sudo systemctl start arx"):
            return doctor.check_gate_secrets({})

    def test_waiting_for_a_set_nobody_alive_holds(self):
        from arx.modules import doctor
        got = self.check("waiting", ["/sys/fs/bpf/arx-sec-5"])
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("arx-sec-5", got["detail"])
        self.assertIn("nadie vivo", got["detail"])
        self.assertIn("sudo arx account recover", got["fix"])
        self.assertIn("reiniciar el servidor", got["fix"])

    def test_a_set_nobody_holds_is_said_even_with_the_guardian_down(self):
        from arx.modules import doctor
        got = self.check("waiting", ["/sys/fs/bpf/arx-sec-5"], guard=False)
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("nadie vivo", got["detail"])

    def test_with_the_guardian_down_and_the_set_held_it_is_the_guardian(self):
        from arx.modules import doctor
        got = self.check("waiting", guard=False)
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("no está en marcha", got["detail"])
        self.assertEqual(got["fix"], "sudo systemctl start arx")

    def test_waiting_for_the_guardian_as_before(self):
        from arx.modules import doctor
        got = self.check("waiting")
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("guardián", got["detail"])

    def test_unpinned_because_another_held_the_place(self):
        from arx.modules import doctor
        got = self.check("unpinned (PermissionError: [Errno 1] Operation not permitted: '/sys/fs/bpf/arx-sec-9')")
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("otro proceso", got["detail"])
        self.assertIn("ls -l /sys/fs/bpf", got["fix"])
        got = self.check("unpinned (FileNotFoundError: [Errno 2] No such file or directory)")
        self.assertIn("monta bpffs", got["fix"])


class TheGuardianSaysWhoKeepsThem(unittest.TestCase):
    def test_the_set_may_be_one_that_is_not_arx(self):
        with mock.patch.object(selfprotect, "_try_handover", lambda st: "no-set"), \
                mock.patch.object(selfprotect, "HANDOVER_GRACE_S", 0.0), \
                mock.patch.dict(selfprotect._gate_seen, {}, clear=True):
            got = selfprotect.secrets_handover({"started": 1.0})
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("no es de Arx", got[0]["detail"])
        self.assertIn("cuando el conjunto no es de Arx", got[0]["why"])
        self.assertIn("12 palabras", got[0]["why"])


if __name__ == "__main__":
    unittest.main()

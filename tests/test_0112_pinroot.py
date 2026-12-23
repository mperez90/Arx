"""0.1.2 · pinroot: el conjunto fijado de los secretos guarda también dónde vive.

Un directorio con el prefijo de los conjuntos en bpffs ya no cuenta por tenerlo: sus programas, mientras el gate (o el
relevo) de un conjunto vive, solo dejan crear ese nombre a su gate registrado (en cualquier bpffs), y nadie monta
encima de lo fijado ni quita su directorio. Y antes de esperar a un conjunto que no es el suyo, o de creer el que le
pasan, el gate comprueba que es de Arx: sus programas por tag, gancho y mapas, y que el núcleo le niegue lo que niega a
quien no está registrado.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm, selfprotect  # noqa: E402
from test_0112_setlinks import ByteVM  # noqa: E402

OFF = {"group_leader": 1, "start": 2, "map_id": 9, "i_ino": 64, "i_sb": 40, "s_dev": 16, "d_inode": 48,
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

    def free(self, pid, tgid, role=bpflsm.ROLE_GATE, registered=True):
        tables = self.tables(gate_registered=False)
        if registered:
            tables["who"][bpflsm.who_key(tgid, role, self.TICKS)] = struct.pack("<I", 1)
        vm = self.vm(pid, tables, None)
        ctx, task = 0x1000, 0x8000
        vm.put(ctx, 8, task)
        vm.put(task + OFF["pid"], 4, pid)
        vm.put(task + OFF["tgid"], 4, tgid)
        vm.put(task + OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK + 5)
        self.assertEqual(vm.run(bpflsm.sec_free_program(OFF, MAPS), ctx), "allow", "no niega nada")
        return set(vm.tables.get("gone", {}))

    def test_a_registered_process_that_goes(self):
        for role in (bpflsm.ROLE_GATE, bpflsm.ROLE_GUARD, bpflsm.ROLE_RELAY):
            self.assertEqual(self.free(self.GATE, self.GATE, role), {bpflsm.who_key(self.GATE, role, self.TICKS)}, role)

    def test_a_thread_or_someone_unregistered(self):
        self.assertEqual(self.free(self.GATE + 1, self.GATE), set(), "un hilo")
        self.assertEqual(self.free(self.OUTSIDER, self.OUTSIDER, registered=False), set())


class TheSetCarriesItsPlace(unittest.TestCase):
    def test_the_new_hooks_are_optional_and_named_for_the_kernel(self):
        new = {"rmdir", "mkdir", "symlink", "create", "link", "renin", "mount", "mvmount", "free"}
        self.assertLessEqual(new, set(bpflsm.SEC_OPTIONAL_HOOKS))
        links = {p[1] for p in bpflsm.SEC_PROGRAMS}
        self.assertEqual(links, set(bpflsm.SEC_LINKS))
        for _h, _l, _b, kname in bpflsm.SEC_PROGRAMS:
            self.assertLessEqual(len(kname), 15, kname)
        self.assertEqual(bpflsm.SEC_HOOKS["renin"], bpflsm.SEC_HOOKS["rename"], "dos programas en inode_rename")
        self.assertEqual(bpflsm.SET_SCHEMA, bpflsm.ROOT_SCHEMA)
        self.assertNotIn(bpflsm.ROOT_MARK, (bpflsm.PIN_MARK, bpflsm.MAPW_MARK, bpflsm.MOUNT_MARK, bpflsm.EXEW_MARK,
                                            bpflsm.SECRET_MARK, bpflsm.PTRACE_MARK, bpflsm.CG_MARK,
                                            bpflsm.ARXFILE_MARK, bpflsm.DEV_MARK))

    def test_without_what_they_need_from_btf_those_hooks_are_not_used(self):
        class Btf:
            def __init__(self, missing):
                self.missing = missing

            def find(self, kind, name):
                return 5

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
        self.assertEqual(bpflsm.SEC_ANY_FD, ("gone",))
        self.assertLessEqual({"lead", "gone"}, set(bpflsm.SEC_OPTIONAL), "un conjunto de antes no los lleva")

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

    def __init__(self, test, ids_value=None, drop=(), wrong_map=None, foreign=(), gone_in_use=None):
        self.t = test
        names = bpflsm.SEC_MAPS + bpflsm.SEC_OPTIONAL
        self.id = {n: 100 + i for i, n in enumerate(names)}
        self.listed = {self.id[n]: (bpflsm.IDS_ANY_FD if n in bpflsm.SEC_ANY_FD else 1) for n in names}
        if ids_value is not None:
            self.listed[self.id["gone"]] = ids_value
        self.drop, self.wrong_map, self.foreign = set(drop), wrong_map, set(foreign)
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
        flags = bpflsm.BPF_F_RDONLY_PROG if name in bpflsm.SEC_RDONLY_PROG else 0
        if name == self.wrong_map:
            vs += 1
        return {"id": self.id[name], "key": ks, "value": vs, "flags": flags}

    def map_create(self, ks, vs, n, kname, kind=None, flags=0):
        return self._fd(("stand", kname))

    def map_items(self, fd, ks, vs, limit=0):
        return {struct.pack("<I", k): struct.pack("<I", v) for k, v in self.listed.items()}

    def link_program(self, lfd):
        link = self.fds[lfd][1]
        hook = next(h for h, l_, _b, _k in bpflsm.SEC_PROGRAMS if l_ == link)
        pfd = self._fd(("prog", link))
        tag = b"F" * 8 if link in self.foreign else link.encode()[:8].ljust(8, b".")
        return pfd, ("linfo", hook), ("pinfo", tag, hook)

    def prog_load(self, insns, btf_id, kname):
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
        return [self.id["who"], self.id["tries"]] + ([self.gone_in_use] if uses_gone else [])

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
                mock.patch.object(bpflsm, "old_builds", lambda link: ()), \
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


class TheGateWaitsOnlyForArx(unittest.TestCase):
    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events = []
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
        k._record_set = lambda: None
        made = []
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_set_orphan", lambda p: None), \
                mock.patch.object(selfprotect, "_drop_unlocked", lambda: None), \
                mock.patch.object(selfprotect, "_totp_ident", lambda: None), \
                mock.patch.object(selfprotect, "set_foreign_why", lambda path, registered=False: why), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "arx"), \
                mock.patch.object(bpflsm.SecretGuard, "create",
                                  lambda me, pin=True: made.append(me) or mock.Mock(path=SET + "0")):
            k._establish_secrets()
        return k, made

    def test_arx_held_by_its_guardian_is_waited_for(self):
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
        with mock.patch.object(selfprotect.os, "stat", lambda p: os.stat_result((0, 0, 77) + (0,) * 7)), \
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
            got = [e for e in k.poll() if e["action"] == "self_denied"]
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


class AHandoffOnlyFromArxAndWithNoArxLeftBehind(unittest.TestCase):
    """H1 (rev-cuentasfix4h): el traspaso de una retirada con permiso solo de un conjunto de Arx, y no si al lado queda
    uno de Arx ocupado sin nadie vivo (lo que deja un Arx parado a la fuerza, que nadie quita hasta reiniciar)."""
    REAL, FAKE, ORPHAN = "/sys/fs/bpf/arx-sec-1", "/sys/fs/bpf/arx-sec-2", "/sys/fs/bpf/arx-sec-3"

    def purge(self, sets, shape=None, occupied=(), holder="none"):
        nv = 7
        want = selfprotect._purge_digest("remove", "boot", nv)
        entries = [{"set": p, "kind": bpflsm.ANCHOR_PURGE_HANDOFF, "aux": 0, "id": nv, "at": 1.0, "digest": want}
                   for p in sets if p != self.ORPHAN]
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(sets)), \
                mock.patch.object(bpflsm, "anchor_entries", lambda root=None: list(entries)), \
                mock.patch.object(selfprotect, "_set_shape_why", lambda path, who_ino=None: (shape or {}).get(path)), \
                mock.patch.object(selfprotect, "_set_occupied", lambda path: path in occupied), \
                mock.patch.object(selfprotect, "_set_holder", lambda path: holder), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "boot"), \
                mock.patch.object(selfprotect, "_soft_count", lambda: 0), \
                mock.patch.dict(selfprotect._handoff, {"used": None}):
            return selfprotect._purge_handoff(nv)

    def test_a_real_handoff_is_taken(self):
        self.assertEqual(self.purge([self.REAL]), (True, True))

    def test_one_from_a_set_that_is_not_arx_is_not(self):
        self.assertEqual(self.purge([self.FAKE], shape={self.FAKE: "foreign l_open"}), (False, True))

    def test_not_with_an_arx_set_left_occupied_by_the_dead(self):
        self.assertEqual(self.purge([self.FAKE, self.ORPHAN], occupied={self.ORPHAN}), (False, True))
        self.assertEqual(self.purge([self.FAKE, self.ORPHAN], occupied={self.ORPHAN}, holder="arx"), (True, True),
                         "con alguien de Arx vivo en él, no es un huérfano")
        self.assertEqual(self.purge([self.FAKE, self.ORPHAN], occupied={self.ORPHAN},
                                    shape={self.ORPHAN: "foreign l_open"}), (True, True),
                         "uno que no es de Arx no dice nada")


class WhatTheKernelStoppedIsSaid(unittest.TestCase):
    def test_a_name_of_the_sets(self):
        got = selfprotect.findings([{"at": 1.0, "action": "self_denied", "sender": 66, "comm": "mkdir", "exe": "/x",
                                     "uid": 0, "sig": bpflsm.ROOT_MARK, "n": 1, "target": 1}])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("bpffs", got[0]["detail"])


if __name__ == "__main__":
    unittest.main()

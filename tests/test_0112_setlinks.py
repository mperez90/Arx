"""0.1.2: el programa de inode_rename del conjunto de los secretos mira el origen y el destino.

Salvo el gate registrado o vacante, nada sale del directorio del conjunto, entra en él ni ocupa el sitio de lo que hay
dentro. El gate que adopta un conjunto sujeta sus enlaces fijados y pone el programa de ahora donde no lo hay.

Sin núcleo: el programa en un intérprete por bytes y lo demás con bpf(2) simulado. Con núcleo: el lab de la VM.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import itertools  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path[:0] = [os.path.join(os.path.dirname(__file__), "..", "src"), os.path.dirname(__file__)]

from arx.modules import bpflsm, bpflsm_hist, hookargs, selfprotect  # noqa: E402
from _fakefds import closes_all_but  # noqa: E402

SET = "/sys/fs/bpf/arx-sec-77"
FULL_OFF = {"group_leader": 1, "start": 2, "f_inode": 3, "i_ino": 4, "i_sb": 5, "s_dev": 6, "d_inode": 7, "mnt_sb": 8,
            "map_id": 9, "i_generation": 10, "tgid": 11,
            "s_magic": 12, "d_name": 13, "qstr_name": 14, "p_dentry": 15, "d_parent": 16, "pid": 17,   # pinroot
            "real_parent": 18, "f_path": 19, "f_mode": 21, "ia_valid": 22, "setattr_dentry": 1,   # los árboles
            "d_sb": 23, "s_root": 24, "i_mode": 25, "i_rdev": 26, "btrfs": {"btrfs_root": 1, "btrfs_vfs_inode": 2, "btrfs_anon_dev": 3}}   # keepguard


class ByteVM:
    """Memoria por bytes y el subconjunto de eBPF que usan los programas del conjunto. `deny_mark`: la instrucción
    «mov r7, marca» de la cola que niega, o None para seguir hasta la salida (y ver lo que se apunta)."""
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
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x67:
                r[dst] = (r[dst] << imm) & self.M64
            elif op == 0x4F:
                r[dst] |= r[src]
            elif op == 0x57:
                r[dst] &= imm & self.M64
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
        name = {v: k for k, v in self.maps.items()}[r[1][1]]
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
        raise AssertionError(n)


class TheSetRenameProgram(unittest.TestCase):
    """El programa de inode_rename, ejecutado: un proceso sin registrar y el gate registrado."""
    OFF = {"group_leader": 1, "start": 2, "map_id": 9, "i_ino": 64, "i_sb": 40, "s_dev": 16, "d_inode": 48}
    MAPS = {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8}
    KEYS = {"who": 16, "ids": 4, "occupied": 4, "pins": 16, "tries": 4, "files": 16}
    OUTSIDER, GATE, TICKS, DEV = 6660, 7770, 4321, 9
    ROOT, SETDIR, L_OPEN, MINE, ELSEWHERE = 1, 1234, 1240, 5000, 6000

    def tables(self):
        return {"occupied": {struct.pack("<I", 0): struct.pack("<I", 1)},
                "who": {bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS): struct.pack("<I", 1)},
                "pins": {bpflsm.file_key(self.DEV, self.SETDIR): struct.pack("<I", 1),
                         bpflsm.file_key(self.DEV, 0): struct.pack("<I", 1)}}

    def rename(self, pid, old_dir, old, new_dir, new, program=None, mark=bpflsm.PIN_MARK):
        """inode_rename(old_dir, old_dentry, new_dir, new_dentry); `new` None: el destino no existe."""
        task, leader = 0x6000, 0x7000
        self.vm = vm = ByteVM(self.MAPS, self.tables(), self.KEYS, pid, deny_mark=mark, task=[task])
        vm.put(task + self.OFF["group_leader"], 8, leader)
        vm.put(leader + self.OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK)
        sb, ctx = 0x4000, 0x1000
        vm.put(sb + self.OFF["s_dev"], 4, self.DEV)
        for i, (kind, ino) in enumerate((("inode", old_dir), ("dentry", old), ("inode", new_dir), ("dentry", new))):
            base = 0x10000 * (i + 2)
            inode = base + 0x800
            if kind == "dentry":
                vm.put(base + self.OFF["d_inode"], 8, 0 if ino is None else inode)
                vm.put(ctx + 8 * i, 8, base)
            else:
                vm.put(ctx + 8 * i, 8, inode)
            if ino is not None:
                vm.put(inode + self.OFF["i_ino"], 8, ino)
                vm.put(inode + self.OFF["i_sb"], 8, sb)
        code = (program or bpflsm.sec_rename_program)(self.OFF, self.MAPS)
        return vm.run(code, ctx)

    def test_nothing_takes_the_place_of_a_pin(self):
        self.assertEqual(self.rename(self.OUTSIDER, self.ROOT, self.MINE, self.SETDIR, self.L_OPEN), "deny")

    def test_it_counts_as_an_attempt(self):
        got = self.rename(self.OUTSIDER, self.ROOT, self.MINE, self.SETDIR, self.L_OPEN, mark=None)
        self.assertEqual(got, "deny")
        self.assertIn(bpflsm.try_key(self.OUTSIDER, bpflsm.PIN_MARK), self.vm.tables.get("tries", {}))

    def test_moving_something_into_the_set_directory_is_denied(self):
        self.assertEqual(self.rename(self.OUTSIDER, self.ROOT, self.MINE, self.SETDIR, None), "deny")

    def test_moving_a_pin_out_is_denied(self):
        self.assertEqual(self.rename(self.OUTSIDER, self.SETDIR, self.L_OPEN, self.ROOT, None), "deny")
        self.assertEqual(self.rename(self.OUTSIDER, self.ROOT, self.SETDIR, self.ROOT, None), "deny", "el directorio")

    def test_another_directory_over_the_set_directory_is_denied(self):
        self.assertEqual(self.rename(self.OUTSIDER, self.ROOT, 7000, self.ROOT, self.SETDIR), "deny")

    def test_the_registered_gate_may(self):
        self.assertEqual(self.rename(self.GATE, self.SETDIR, 1300, self.SETDIR, self.L_OPEN), "allow")

    def test_renames_elsewhere_pass(self):
        self.assertEqual(self.rename(self.OUTSIDER, self.ROOT, self.MINE, self.ROOT, None), "allow")
        self.assertEqual(self.rename(self.OUTSIDER, self.ROOT, self.MINE, self.ROOT, self.ELSEWHERE), "allow")

    def test_the_set_uses_this_program(self):
        rename = [p for p in bpflsm.SEC_PROGRAMS if p[0] == "rename"][0]
        self.assertIs(rename[2], bpflsm.sec_rename_program)
        self.assertLessEqual(len(rename[3]), 15, "BPF_OBJ_NAME_LEN")
        off = {**HOOK_IDS, **FULL_OFF}
        m = {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8}
        self.assertIn(bpflsm_hist._v_pin_1054d671(off, m), [b(off, m) for b in bpflsm.old_builds("l_rename")])
        self.assertNotIn(rename[2](off, m), [b(off, m) for b in bpflsm.old_builds("l_rename")])
        self.assertNotIn(".", bpflsm.MEND_SUFFIX, "bpffs niega los nombres con punto")


class _Fds:
    """Descriptores de mentira: cuáles se cierran."""

    def __init__(self):
        self.closed = []

    def close(self, fd):
        self.closed.append(fd)


HOOK_IDS = {h: 100 + i for i, h in enumerate(bpflsm.SEC_HOOKS)}
CUR, OLD = b"CURTAG00", b"OLDTAG00"
SET_MAPS = (11, 12, 13)                   # los mapas del conjunto que usa el programa, en su orden


def _linfo(btf_id, attach_type=bpflsm.BPF_LSM_MAC):
    return struct.pack("<IIIIIII", bpflsm.BPF_LINK_TYPE_TRACING, 7, 8, 0, attach_type, 1, btf_id) + bytes(36)


def _pinfo(tag, btf_id, name=b"", ptype=bpflsm.BPF_PROG_TYPE_LSM):
    b = bytearray(bpflsm.PROG_INFO_SIZE)
    struct.pack_into("<I", b, 0, ptype)
    b[8:16] = tag
    b[64:64 + len(name)] = name
    struct.pack_into("<I", b, 224, btf_id)
    return bytes(b)


class TheAdoptingGateHoldsTheLinks(unittest.TestCase):
    """El programa de cada enlace fijado se reconoce por su tag (lo calcula el núcleo) y su gancho, no por su nombre."""

    def guard(self, pins, off=HOOK_IDS, maps=None, ref_btf=None):
        """`pins`: {enlace: (tag, gancho del enlace, gancho del programa) | None (no es un enlace de LSM) | «missing»}.
        Lo que no está, el programa de esta versión en su gancho. `maps`: {enlace: ids de los mapas que usa lo fijado}
        (si no, los del conjunto)."""
        g = bpflsm.SecretGuard(SET, {"who": 3, "files": 4}, {}, False)
        fds, by_fd = _Fds(), {}
        ref_btf = ref_btf or {}

        def obj_get(path, flags=0):
            n = os.path.basename(path)
            if pins.get(n) == "missing":
                raise bpflsm.BpfError(2, "ENOENT")
            fd = 100 + len(by_fd)
            by_fd[fd] = n
            return fd

        def link_program(lfd):
            n = by_fd[lfd]
            hook = [p[0] for p in bpflsm.SEC_PROGRAMS if p[1] == n][0]
            got = pins.get(n, (CUR, HOOK_IDS[hook], HOOK_IDS[hook]))
            if got is None:
                raise bpflsm.BpfError(0, "not a link")
            tag, lbtf, pbtf = got
            return 500 + lfd, _linfo(lbtf), _pinfo(tag, pbtf, name=b"arx_sec_" + hook.encode())
        tags = {p[1]: {CUR: ("ok", SET_MAPS, ref_btf.get(p[0], HOOK_IDS[p[0]])),
                       **({OLD: ("old", SET_MAPS, ref_btf.get(p[0], HOOK_IDS[p[0]]))}
                          if bpflsm.old_builds(p[1]) else {})}
                for p in bpflsm.SEC_PROGRAMS}
        with mock.patch.object(bpflsm, "obj_get", obj_get), mock.patch.object(bpflsm, "link_program", link_program), \
                mock.patch.object(bpflsm.SecretGuard, "expected_tags", lambda self, off: tags), \
                mock.patch.object(bpflsm, "prog_map_ids", lambda pfd: list((maps or {}).get(by_fd[pfd - 500],
                                                                                           SET_MAPS))), \
                mock.patch.object(bpflsm.os, "close", fds.close):
            unheld = g.hold_links(off)
        return g, unheld, fds, by_fd

    def test_its_own_programs_are_held(self):
        g, unheld, _fds, _ = self.guard({})
        self.assertEqual(unheld, {})
        for _hook, link, _b, _n in bpflsm.SEC_PROGRAMS:
            self.assertIn(link, g.fds)
            self.assertIn("p_" + link[2:], g.fds)

    def test_a_program_of_an_earlier_version_is_held_and_marked(self):
        h = HOOK_IDS["rename"]
        g, unheld, _fds, _ = self.guard({"l_rename": (OLD, h, h)})
        self.assertEqual(unheld, {"l_rename": "old"})
        self.assertIn("l_rename", g.fds, "se sujeta igual hasta reponerlo")

    def test_a_program_with_another_tag_is_foreign(self):
        """Un programa de LSM en su gancho con otras instrucciones (otro tag), aunque tenga el nombre de Arx."""
        h = HOOK_IDS["open"]
        g, unheld, fds, by_fd = self.guard({"l_open": (b"ELSEWHAT", h, h)})
        self.assertEqual(unheld, {"l_open": "foreign"})
        self.assertNotIn("l_open", g.fds)
        self.assertTrue([fd for fd, n in by_fd.items() if n == "l_open"][0] in fds.closed)

    def test_the_maps_count(self):
        """El programa de Arx (mismo tag, mismo gancho) con otros mapas que los de este conjunto."""
        for maps in ((11, 12, 99), (11, 12), (11, 12, 13, 14)):
            g, unheld, _fds, _ = self.guard({}, maps={"l_open": maps})
            self.assertEqual(unheld, {"l_open": "foreign"}, maps)
            self.assertNotIn("l_open", g.fds)

    def test_the_same_maps_in_another_order_do_not_count(self):
        """Dos mapas de la misma forma, uno en el sitio del otro (el tag pone a cero sus referencias): otro orden."""
        for perm in itertools.permutations(SET_MAPS):
            if perm == SET_MAPS:
                continue
            _g, unheld, _fds, _ = self.guard({}, maps={"l_open": perm})
            self.assertEqual(unheld, {"l_open": "foreign"}, perm)

    def test_the_hook_counts(self):
        h, other = HOOK_IDS["open"], HOOK_IDS["unlink"]
        for pin in ((CUR, other, h), (CUR, h, other)):
            _g, unheld, _fds, _ = self.guard({"l_open": pin})
            self.assertEqual(unheld, {"l_open": "foreign"}, pin)
        for pin in ((CUR, 0, 0), (CUR, 0, h), (CUR, h, 0)):
            _g, unheld, _fds, _ = self.guard({"l_open": pin})
            self.assertEqual(unheld, {"l_open": "foreign"}, f"con el gancho resuelto, sin ceros: {pin}")
        _g, unheld, _fds, _ = self.guard({"l_open": (CUR, h, 0)}, ref_btf={"open": 0})
        self.assertEqual(unheld, {}, "un núcleo que no da attach_btf_id del programa: ese campo, a cero")
        _g, unheld, _fds, _ = self.guard({"l_open": (CUR, h, h)}, ref_btf={"open": 0})
        self.assertEqual(unheld, {"l_open": "foreign"})

    def test_the_link_attach_type_counts(self):
        h = HOOK_IDS["open"]
        self.assertTrue(bpflsm.link_hook_ok(_linfo(h), _pinfo(CUR, h), h, h))
        self.assertFalse(bpflsm.link_hook_ok(_linfo(h, attach_type=0), _pinfo(CUR, h), h, h))
        self.assertFalse(bpflsm.link_hook_ok(_linfo(h, attach_type=24), _pinfo(CUR, h), h, h))
        self.assertFalse(bpflsm.link_hook_ok(_linfo(h), _pinfo(CUR, h), 0, h), "sin gancho resuelto")

    def test_what_is_not_arxs_is_not_held(self):
        g, unheld, fds, by_fd = self.guard({"l_open": None, "l_umount": "missing"})
        self.assertEqual(unheld, {"l_open": "foreign", "l_umount": "missing"})
        self.assertNotIn("l_open", g.fds)

    def test_without_btf_nothing_is_held(self):
        g, unheld, _fds, by_fd = self.guard({}, off=None)
        self.assertEqual((unheld, by_fd), ({}, {}))

    def test_adopt_holds_them_and_the_directory(self):
        import inspect
        src = inspect.getsource(bpflsm.SecretGuard.adopt)
        self.assertIn("g.unheld = g.hold_links(off)", src)
        self.assertIn("g.dir_fd = set_dir_fd(path)", src)
        self.assertIn("g.dir_fd = set_dir_fd(path)", inspect.getsource(bpflsm.SecretGuard.create))


class CloseLetsGoOfTheDirectory(unittest.TestCase):
    def test_close_closes_the_directory_and_the_descriptors(self):
        g = bpflsm.SecretGuard(SET, {"who": 3, "files": 4, "l_open": 5}, {}, False)
        g.dir_fd = 77
        closed = []
        with mock.patch.object(bpflsm.os, "close", closed.append):
            g.close()
        self.assertEqual(sorted(closed), [3, 4, 5, 77])
        self.assertIsNone(g.dir_fd)

    def test_the_gate_status_says_what_is_left_to_put_back(self):
        import inspect
        self.assertIn('"secrets_unheld"', inspect.getsource(selfprotect.Keeper._dispatch))


class LinkProgramIsByKind(unittest.TestCase):
    def run_it(self, ltype, ptype, fdinfo="link_id:\t7\n"):
        infos = {5: struct.pack("<III", ltype, 7, 8) + bytes(52), 9: _pinfo(CUR, 1, ptype=ptype)}
        closed = []
        with mock.patch("builtins.open", mock.mock_open(read_data=fdinfo)), \
                mock.patch.object(bpflsm, "obj_info", lambda fd, size=88: infos[fd]), \
                mock.patch.object(bpflsm, "_sys", lambda cmd, attr: 9), \
                mock.patch.object(bpflsm.os, "close", closed.append):
            return bpflsm.link_program(5), closed

    def test_an_lsm_program_on_a_tracing_link(self):
        (pfd, linfo, pinfo), _ = self.run_it(bpflsm.BPF_LINK_TYPE_TRACING, bpflsm.BPF_PROG_TYPE_LSM)
        self.assertEqual((pfd, bpflsm.prog_tag(pinfo)), (9, CUR))

    def test_a_program_that_is_not_lsm_is_refused(self):
        with self.assertRaises(bpflsm.BpfError):
            self.run_it(bpflsm.BPF_LINK_TYPE_TRACING, 26)

    def test_another_kind_of_link_or_object(self):
        with self.assertRaises(bpflsm.BpfError):
            self.run_it(1, bpflsm.BPF_PROG_TYPE_LSM)
        with self.assertRaises(bpflsm.BpfError):
            self.run_it(bpflsm.BPF_LINK_TYPE_TRACING, bpflsm.BPF_PROG_TYPE_LSM, fdinfo="map_id:\t3\n")


class ProgMapIds(unittest.TestCase):
    def test_it_reads_the_ids_the_kernel_writes(self):
        import ctypes

        def sys_(cmd, attr):
            info_addr = struct.unpack_from("<Q", attr, 8)[0]
            info = (ctypes.c_char * bpflsm.PROG_INFO_SIZE).from_address(info_addr)
            cap = struct.unpack_from("<I", bytes(info), 52)[0]
            ids_addr = struct.unpack_from("<Q", bytes(info), 56)[0]
            arr = (ctypes.c_uint32 * cap).from_address(ids_addr)
            for i, v in enumerate((41, 42, 43)):
                arr[i] = v
            struct.pack_into("<I", info, 52, 3)
            return 0
        with mock.patch.object(bpflsm, "_sys", sys_):
            self.assertEqual(bpflsm.prog_map_ids(7), [41, 42, 43])


class ProgMapIdsCeiling(unittest.TestCase):
    def test_more_maps_than_room_is_refused(self):
        import ctypes

        def sys_(cmd, attr):
            info_addr = struct.unpack_from("<Q", attr, 8)[0]
            info = (ctypes.c_char * bpflsm.PROG_INFO_SIZE).from_address(info_addr)
            struct.pack_into("<I", info, 52, 17)
            return 0
        with mock.patch.object(bpflsm, "_sys", sys_):
            with self.assertRaises(bpflsm.BpfError):
                bpflsm.prog_map_ids(7)


class GuardRegistered(unittest.TestCase):
    def registered(self, entries):
        st = selfprotect._stat(os.getpid())
        ticks = st[1] if st else 0

        def elem(cmd, fd, key, value=None, flags=0):
            if key in {bpflsm.who_key(p, r, ticks) for p, r in entries}:
                return b"\1\0\0\0"
            raise bpflsm.BpfError(2, "ENOENT")
        with mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 9), \
                mock.patch.object(bpflsm, "_elem", elem), mock.patch.object(selfprotect.os, "close", closes_all_but(9)):
            return selfprotect._guard_registered(SET)

    def test_with_the_guardian_role(self):
        self.assertTrue(self.registered({(os.getpid(), bpflsm.ROLE_GUARD)}))

    def test_with_the_gate_role_it_is_not(self):
        self.assertFalse(self.registered({(os.getpid(), bpflsm.ROLE_GATE)}))
        self.assertFalse(self.registered(set()))

    def test_without_the_map(self):
        with mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: (_ for _ in ()).throw(OSError(2, "x"))):
            self.assertFalse(selfprotect._guard_registered(SET))


class TheExpectedTagsComeFromTheKernel(unittest.TestCase):
    def test_this_version_and_the_earlier_rename(self):
        g = bpflsm.SecretGuard(SET, {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8, "lead": 9,
                                     "gone": 10, **{n: 11 + i for i, n in enumerate((*bpflsm.TREE_MAPS, "keep"))}}, {}, False)
        loaded = {}
        counter = iter(range(300, 550))

        def prog_load(insns, btf_id, name, **_kw):
            fd = next(counter)
            loaded[fd] = insns
            return fd, ""
        off = {**HOOK_IDS, **FULL_OFF}
        with mock.patch.object(bpflsm, "prog_load", prog_load), mock.patch.object(hookargs, "of", lambda tid: {}), \
                mock.patch.object(bpflsm, "obj_info", lambda fd, size=88: _pinfo(bytes([fd % 256]) * 8, 0)), \
                mock.patch.object(bpflsm, "prog_map_ids", lambda pfd: [21, 22, pfd]), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None):
            tags = g.expected_tags(off)
        self.assertEqual(set(tags), {p[1] for p in bpflsm.SEC_PROGRAMS})
        self.assertEqual(sorted(v[0] for v in tags["l_rename"].values()),
                         ["ok"] + ["old"] * len(bpflsm.old_builds("l_rename")))
        for link in tags:
            self.assertEqual(sorted(v[0] for v in tags[link].values()),
                             ["ok"] + ["old"] * len(bpflsm.old_builds(link)), link)
        old_fd = [fd for fd, ins in loaded.items() if ins == bpflsm_hist._v_pin_1054d671(off, g.fds)]
        self.assertTrue(old_fd and bytes([old_fd[-1] % 256]) * 8 in tags["l_rename"])
        self.assertEqual(tags["l_rename"][bytes([old_fd[-1] % 256]) * 8][1], (21, 22, old_fd[-1]),
                         "con los mapas que usa, en su orden")
        self.assertEqual(tags["l_rename"][bytes([old_fd[-1] % 256]) * 8][2], 0, "y el gancho que da el núcleo")


class TheGuardianHoldsTheSets(unittest.TestCase):
    """El guardián sujeta el directorio (O_PATH) y los enlaces de los conjuntos donde está registrado; un cambio en lo
    fijado solo se sigue cuando el gate dice que tiene ese conjunto con sus programas y nada por reponer."""

    def setUp(self):
        selfprotect._set_holds.clear()
        self.addCleanup(selfprotect._set_holds.clear)
        self.inodes = {n: 10 + i for i, n in enumerate(bpflsm.SEC_LINKS)}
        self.sets, self.closed, self.got = [SET], [], []
        counter = itertools.count(600)

        def obj_get(path, flags=0):
            fd = next(counter)
            self.got.append((os.path.basename(path), fd))
            return fd

        def stat(path):
            n = os.path.basename(path)
            if n not in self.inodes:
                raise FileNotFoundError(path)
            return mock.Mock(st_ino=self.inodes[n])
        self.registered = {SET}
        for p in (mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(self.sets)),
                  mock.patch.object(selfprotect, "_guard_registered", lambda path: path in self.registered),
                  mock.patch.object(bpflsm, "set_dir_fd", lambda path: 900),
                  mock.patch.object(bpflsm, "obj_get", obj_get),
                  mock.patch.object(selfprotect.os, "stat", stat),
                  mock.patch.object(selfprotect.os, "close", self.closed.append)):
            p.start()
            self.addCleanup(p.stop)

    def test_the_directory_and_every_link(self):
        selfprotect.guardian_hold_sets(None)
        h = selfprotect._set_holds[SET]
        self.assertEqual(h["dir"], 900)
        self.assertEqual(set(h["links"]), set(bpflsm.SEC_LINKS))

    def test_a_pin_replaced_without_the_gate_keeps_the_old_link_held(self):
        selfprotect.guardian_hold_sets(None)
        first = selfprotect._set_holds[SET]["links"]["l_open"][0]
        self.inodes["l_open"] = 99
        selfprotect.guardian_hold_sets(None)
        selfprotect.guardian_hold_sets({"secrets": "waiting", "secrets_set": SET})
        self.assertEqual(selfprotect._set_holds[SET]["links"]["l_open"][0], first)
        self.assertNotIn(first, self.closed)
        selfprotect.guardian_hold_sets({"secrets": "kernel", "secrets_set": SET})
        selfprotect.guardian_hold_sets({"secrets": "kernel", "secrets_set": SET, "secrets_unheld": ["l_open"]})
        self.assertEqual(selfprotect._set_holds[SET]["links"]["l_open"][0], first,
                         "«kernel» con enlaces por reponer (o sin decirlo): aún no se sigue")
        self.assertNotIn(first, self.closed)
        selfprotect.guardian_hold_sets({"secrets": "kernel", "secrets_set": SET, "secrets_unheld": []})
        self.assertNotEqual(selfprotect._set_holds[SET]["links"]["l_open"][0], first)
        self.assertIn(first, self.closed, "el gate lo repuso: se sigue lo nuevo")

    def test_the_gates_set_first_even_before_it_registers(self):
        olds = [SET + str(i) for i in range(6)]
        gate_set = "/sys/fs/bpf/arx-sec-99"
        self.sets = olds + [gate_set]
        self.registered = set(olds)
        selfprotect.guardian_hold_sets(None)
        self.assertEqual(len(selfprotect._set_holds), selfprotect.GUARD_SETS_MAX)
        self.assertNotIn(gate_set, selfprotect._set_holds)
        selfprotect.guardian_hold_sets({"secrets": "kernel", "secrets_set": gate_set})
        self.assertIn(gate_set, selfprotect._set_holds, "el del gate, aunque el tope esté lleno y sin registro aún")

    def test_only_sets_where_it_is_registered_and_a_ceiling(self):
        others = [SET + str(i) for i in range(8)]
        self.sets = [SET] + others
        selfprotect.guardian_hold_sets(None)
        self.assertEqual(set(selfprotect._set_holds), {SET}, "los que no son suyos no se sujetan")
        self.registered = set(self.sets)
        selfprotect.guardian_hold_sets(None)
        self.assertEqual(len(selfprotect._set_holds), selfprotect.GUARD_SETS_MAX)
        self.assertIn(SET, selfprotect._set_holds)

    def test_a_set_that_goes_is_let_go(self):
        selfprotect.guardian_hold_sets(None)
        self.sets = []
        selfprotect.guardian_hold_sets(None)
        self.assertNotIn(SET, selfprotect._set_holds)
        self.assertIn(900, self.closed)
        self.assertEqual(len(self.closed), 1 + len(bpflsm.SEC_LINKS))

    def test_the_guardian_sweep_calls_it(self):
        import inspect
        self.assertIn("guardian_hold_sets(st)", inspect.getsource(selfprotect.keep_dropin))


class MendingPutsTheProgramBack(unittest.TestCase):
    def mend(self, links, attach_fails=False, leftover=True):
        g = bpflsm.SecretGuard(SET, {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7, "tries": 8,
                                     "l_rename": 40, "p_rename": 41}, {}, False)
        g.unheld = {n: "old" for n in links}
        order, fds = [], _Fds()
        counter = iter(range(200, 300))

        def attach(pfd):
            if attach_fails and len([o for o in order if o[0] == "attach"]) == 1:
                raise bpflsm.BpfError(22, "EINVAL")
            fd = next(counter)
            order.append(("attach", fd))
            return fd

        def unlink(path):
            order.append(("unlink", os.path.basename(path)))
            if not leftover:
                raise FileNotFoundError(path)
        with mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: {**{h: 1 for h in bpflsm.SEC_HOOKS}, **FULL_OFF}), \
                mock.patch.object(bpflsm, "prog_load", lambda insns, btf_id, name, **_kw: (next(counter), "")), \
                mock.patch.object(bpflsm, "attach", attach), \
                mock.patch.object(bpflsm, "obj_pin", lambda fd, path: order.append(("pin", os.path.basename(path)))), \
                mock.patch.object(bpflsm.os, "unlink", unlink), \
                mock.patch.object(bpflsm.os, "replace",
                                  lambda a, b: order.append(("replace", os.path.basename(a), os.path.basename(b)))), \
                mock.patch.object(bpflsm.os, "close", fds.close):
            if attach_fails:
                with self.assertRaises(bpflsm.BpfError):
                    g.mend(links)
            else:
                g.mend(links)
        return g, order, fds

    def test_all_hooked_before_any_pin_is_replaced(self):
        _g, order, _ = self.mend(["l_rename", "l_open"])
        kinds = [o[0] for o in order]
        self.assertEqual(kinds[:2], ["attach", "attach"], "los dos enganchados antes de tocar lo fijado")
        self.assertEqual([o for o in order if o[0] == "replace"],
                         [("replace", "l_open-new", "l_open"), ("replace", "l_rename-new", "l_rename")])

    def test_a_leftover_temporary_goes_first(self):
        _g, order, _ = self.mend(["l_rename"])
        i_unlink = order.index(("unlink", "l_rename-new"))
        self.assertLess(i_unlink, order.index(("pin", "l_rename-new")))
        _g, order, _ = self.mend(["l_rename"], leftover=False)
        self.assertIn(("pin", "l_rename-new"), order)

    def test_the_old_program_is_let_go_and_the_new_one_held(self):
        g, _order, fds = self.mend(["l_rename"])
        self.assertIn(40, fds.closed)
        self.assertIn(41, fds.closed)
        self.assertNotEqual(g.fds["l_rename"], 40)
        self.assertEqual(g.unheld, {})

    def test_if_hooking_fails_nothing_is_touched(self):
        g, order, fds = self.mend(["l_rename", "l_open"], attach_fails=True)
        self.assertFalse([o for o in order if o[0] in ("pin", "replace")])
        self.assertEqual(g.fds["l_rename"], 40)
        self.assertTrue(fds.closed, "lo nuevo se suelta")


class TheGateMends(unittest.TestCase):
    def keeper(self, unheld, fail=False):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.totp_wait, k.sec_state = __import__("threading").Lock(), [], False, "kernel"
        k._me = lambda: (1, 2)
        k._registered = lambda: True
        k._sight_check = lambda: None   # dónde está el bpffs de esta máquina no es lo que se prueba (test_0112_pinroot)
        k.totp_inode = None
        k.sec = mock.Mock(path=SET, unheld=dict(unheld), schema=99)   # el esquema de ahora (no hay que subirlo)
        if fail:
            k.sec.mend.side_effect = bpflsm.BpfError(1, "Operation not permitted")
        return k

    def sync(self, k):
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None):
            k._sync_secrets()

    def test_a_replaced_pin_is_told_and_mended(self):
        k = self.keeper({"l_open": "foreign", "l_rename": "old"})
        self.sync(k)
        k.sec.mend.assert_called_once()
        self.assertEqual(sorted(k.sec.mend.call_args[0][0]), ["l_open", "l_rename"])
        ev = [e for e in k.events if e["action"] == "self_set_pin_replaced"]
        self.assertEqual([e["pins"] for e in ev], [["l_open"]])
        f = selfprotect.findings(ev)
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("crit", "self_tamper"))

    def test_an_earlier_version_alone_is_no_event(self):
        k = self.keeper({"l_rename": "old"})
        self.sync(k)
        k.sec.mend.assert_called_once()
        self.assertEqual(k.events, [])

    def test_if_it_fails_it_waits_and_says_it_once(self):
        k = self.keeper({"l_rename": "old"}, fail=True)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.sync(k)
            self.sync(k)
        self.assertEqual(k.sec.mend.call_count, 1)
        self.assertIn("not mended", k.sec_state)
        self.assertEqual(out.getvalue().count("⚠"), 1)


if __name__ == "__main__":
    unittest.main()

"""v0.1.0 · fase 6 · W5: el backend eBPF-LSM del gate (experimental): BTF, ensamblador, el programa (en un intérprete
propio del subconjunto, sin núcleo), el mapa de servicios protegidos y su encaje con fanotify.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, gate  # noqa: E402


# ── un BTF de juguete ────────────────────────────────────────────────────────
class BTFBuilder:
    def __init__(self):
        self.strs = b"\0"
        self.types = b""
        self.n = 0

    def s(self, name: str) -> int:
        if not name:
            return 0
        off = len(self.strs)
        self.strs += name.encode() + b"\0"
        return off

    def add(self, name, kind, vlen, size_type, extra=b"", kflag=0) -> int:
        self.types += struct.pack("<III", self.s(name), (kflag << 31) | (kind << 24) | vlen, size_type) + extra
        self.n += 1
        return self.n

    def struct_(self, name, size, members, kind=4):
        extra = b"".join(struct.pack("<III", self.s(m), t, off_bits) for m, t, off_bits in members)
        return self.add(name, kind, len(members), size, extra)

    def blob(self) -> bytes:
        hdr = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(self.types), len(self.types), len(self.strs))
        return hdr + self.types + self.strs


def toy_btf() -> bytes:
    b = BTFBuilder()
    u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))           # 1
    ptr = b.add("", 2, 0, u64)                                             # 2: un puntero cualquiera
    b.struct_("super_block", 128, [("s_dev", u64, 16 * 8), ("s_magic", u64, 96 * 8)])
    b.struct_("inode", 256, [("i_mode", u64, 0), ("i_uid", u64, 4 * 8), ("i_sb", ptr, 40 * 8), ("i_ino", u64, 64 * 8)])
    anon = b.struct_("", 16, [("f_llist", u64, 0), ("f_inode", ptr, 8 * 8)], kind=5)   # union anónima
    b.struct_("file", 200, [("f_lock", u64, 0), ("", anon, 32 * 8)])     # f_inode = 32 + 8 = 40
    tdef = b.add("file_t", 8, 0, 0)                                        # typedef sin destino (ruido)
    b.struct_("linux_binprm", 300, [("vma", ptr, 0), ("file", ptr, 64 * 8)])
    proto = b.add("", 13, 0, 0)
    b.add("bpf_lsm_bprm_check_security", 12, 0, proto)
    assert tdef
    return b.blob()


class BTFParse(unittest.TestCase):
    def test_offsets_from_a_toy_kernel(self):
        off = bpflsm.offsets(bpflsm.BTF(toy_btf()))
        self.assertEqual((off["walk"], off["btrfs"]), (None, None))     # sin lo de subir por directorios
        self.assertEqual({k: v for k, v in off.items() if k not in ("hook", "walk", "btrfs")},
                         {"file": 64, "f_inode": 40, "i_sb": 40, "i_ino": 64, "i_uid": 4, "s_magic": 96, "s_dev": 16})
        self.assertGreater(off["hook"], 0)

    def test_the_size_of_a_struct_or_a_union(self):
        b = BTFBuilder()
        u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        b.struct_("inode", 24, [("i_mode", u64, 0)])
        b.struct_("bpf_attr", 168, [("cmd", u64, 0)], kind=5)
        btf = bpflsm.BTF(b.blob())
        self.assertEqual([btf.size(n) for n in ("inode", "bpf_attr", "unsigned long", "no_esta")], [24, 168, None, None])

    def test_not_btf(self):
        with self.assertRaises(ValueError):
            bpflsm.BTF(b"\0" * 64)

    def test_missing_field_means_no_program(self):
        b = BTFBuilder()
        u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        b.struct_("inode", 8, [("i_mode", u64, 0)])
        self.assertIsNone(bpflsm.offsets(bpflsm.BTF(b.blob())))


# ── un intérprete del subconjunto ────────────────────────────────────────────
class VM:
    """Memoria por direcciones (u64), mapas hash de Python y los tres helpers que usa el programa."""

    def __init__(self, maps, cgroup, ancestors=None):
        self.mem: dict[int, int] = {}
        self.maps = maps                # fd → {"vs": tamaño del valor, "d": {clave: dirección}}
        self.cgroup = cgroup
        self.ancestors = ancestors or {2: cgroup}   # nivel → id del cgroup ancestro de quien ejecuta
        self.heap = 0x900000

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
                r[dst] = imm & 0xFFFFFFFFFFFFFFFF
            elif code == 0x07:
                r[dst] = (r[dst] + imm) & 0xFFFFFFFFFFFFFFFF
            elif code == 0x79:
                r[dst] = self.mem.get(r[src] + off, 0)
            elif code == 0x61:
                r[dst] = self.mem.get(r[src] + off, 0) & 0xFFFFFFFF
            elif code == 0x63:
                self.mem[r[dst] + off] = r[src] & 0xFFFFFFFF
            elif code == 0x7B:
                self.mem[r[dst] + off] = r[src]
            elif code == 0x7A:
                self.mem[r[dst] + off] = imm
            elif code == 0xDB:
                self.mem[r[dst] + off] = self.mem.get(r[dst] + off, 0) + r[src]
            elif code == 0x18:
                r[dst] = ("map", imm)
                pc += 1
            elif code in (0x55, 0x15):
                if (r[dst] != (imm & 0xFFFFFFFFFFFFFFFF)) == (code == 0x55):
                    pc += off
            elif code == 0x05:
                pc += off
            elif code == 0x85:
                r[0] = self.helper(imm, r)
            elif code == 0x95:
                v = r[0]
                return v - (1 << 64) if v >= 1 << 63 else v
            else:
                raise AssertionError(f"opcode {code:#x}")
        raise AssertionError("no exit")

    def helper(self, n, r):
        if n == bpflsm.HELPER_CGROUP_ID:
            return self.cgroup
        if n == bpflsm.HELPER_ANCESTOR_CGROUP:
            return self.ancestors.get(r[1], 0)
        m = self.maps[r[1][1]]
        key = self.mem[r[2]]
        if n == bpflsm.HELPER_MAP_LOOKUP:
            return m["d"].get(key, 0)
        if n == bpflsm.HELPER_MAP_UPDATE:
            a = self.alloc(m["vs"])
            for i in range(0, m["vs"], 8):
                self.mem[a + i] = self.mem.get(r[3] + i, 0)
            m["d"][key] = a
            return 0
        raise AssertionError(n)


OFF = {"file": 64, "f_inode": 40, "i_sb": 40, "i_ino": 64, "s_magic": 96, "s_dev": 16, "hook": 1}
SHM_DEV, MEMFD_DEV = 25, 9          # el /dev/shm vigilado y el montaje interno de shmem (memfd)


class Program(unittest.TestCase):
    def kernel(self, magic, cgroup, protected, dev=SHM_DEV, ancestors=None):
        vm = VM({3: {"vs": 4, "d": {}}, 4: {"vs": 16, "d": {}}, 5: {"vs": 4, "d": {}}}, cgroup, ancestors)
        for cg in protected:
            vm.maps[3]["d"][cg] = vm.alloc(4)
        vm.maps[5]["d"][SHM_DEV] = a = vm.alloc(4)
        vm.mem[a] = bpflsm.ZONE_TMPFS                                  # (lo que pone set_zones)
        ctx, bprm, f, ino, sb = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000
        vm.mem.update({ctx: bprm, bprm + 64: f, f + 40: ino, ino + 64: 4242, ino + 40: sb, sb + 96: magic, sb + 16: dev})
        return vm, ctx

    def test_a_protected_service_running_from_tmpfs_is_denied_and_counted(self):
        prog = bpflsm.program(OFF, 3, 4, 5)
        vm, ctx = self.kernel(bpflsm.TMPFS_MAGIC, 77, {77})
        self.assertEqual(vm.run(prog, ctx), -bpflsm.EPERM)
        a = vm.maps[4]["d"][77]
        self.assertEqual((vm.mem[a], vm.mem[a + 8]), (1, 4242))
        self.assertEqual(vm.run(prog, ctx), -bpflsm.EPERM)
        self.assertEqual(vm.mem[a], 2)                                     # la segunda vez, suma

    def test_the_unit_counts_not_the_threads_sub_cgroup(self):
        """Revisión de seguridad: con subárbol delegado, un hilo en un sub-cgroup threaded profundo (que el mapa no
        tenía) ejecutaba sin que nadie lo negara. El programa mira el ancestro de la unidad."""
        prog = bpflsm.program(OFF, 3, 4, 5)
        vm, ctx = self.kernel(bpflsm.TMPFS_MAGIC, 9999, {77}, ancestors={2: 77, 3: 500, 4: 501, 5: 9999})
        self.assertEqual(vm.run(prog, ctx), -bpflsm.EPERM)
        self.assertIn(77, vm.maps[4]["d"])                                 # contado por la unidad
        vm, ctx = self.kernel(bpflsm.TMPFS_MAGIC, 9999, {88}, ancestors={2: 10, 3: 88, 4: 9999})
        self.assertEqual(vm.run(prog, ctx), -bpflsm.EPERM)                 # system.slice/y.slice/x.service
        vm, ctx = self.kernel(bpflsm.TMPFS_MAGIC, 5, {77}, ancestors={})   # en la raíz (nivel < 2)
        self.assertEqual(vm.run(prog, ctx), 0)

    def test_everything_else_is_allowed(self):
        prog = bpflsm.program(OFF, 3, 4, 5)
        vm, ctx = self.kernel(0xEF53, 77, {77})                            # ext4: /usr/bin
        self.assertEqual(vm.run(prog, ctx), 0)
        vm, ctx = self.kernel(bpflsm.TMPFS_MAGIC, 78, {77})                # otro cgroup (tu sesión)
        self.assertEqual(vm.run(prog, ctx), 0)
        vm, ctx = self.kernel(bpflsm.TMPFS_MAGIC, 77, {77}, dev=MEMFD_DEV)  # revisión: un memfd (runc) o /run
        self.assertEqual(vm.run(prog, ctx), 0)
        self.assertEqual(vm.maps[4]["d"], {})

    def test_encoding(self):
        self.assertEqual(bpflsm.mov_imm(0, -1), bytes([0xB7, 0x00, 0, 0]) + struct.pack("<i", -1))
        self.assertEqual(bpflsm.ld_map_fd(1, 9)[:2], bytes([0x18, 0x11]))
        prog = bpflsm.assemble([("ja", "end"), bpflsm.mov_imm(0, 1), "end", bpflsm.exit_()])
        self.assertEqual(struct.unpack_from("<BBhi", prog, 0)[2], 1)        # salta la instrucción siguiente
        self.assertEqual(len(bpflsm.program(OFF, 3, 4, 5)) % 8, 0)


# ── el mapa de servicios y el encaje con fanotify ────────────────────────────
class Wiring(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)

    def test_service_cgroups_skip_arx_and_units_with_their_own_allows(self):
        for unit in ("nginx.service", "arx.service", "arx-gate.service", "app.service", "user@1000.service",
                     "arxlab-bpf.service"):
            (self.d / "system.slice" / unit / "sub" / "deeper").mkdir(parents=True)
        (self.d / "system.slice" / "foo.slice" / "inner.service").mkdir(parents=True)
        got = gate.service_cgroups(skip={"app.service"}, root=str(self.d))
        # lab de eBPF-LSM: «arxlab-bpf.service» no es de Arx (antes se saltaba todo lo que empezara por «arx»)
        self.assertEqual(set(got.values()), {"nginx.service", "user@1000.service", "arxlab-bpf.service",
                                             "inner.service"})
        self.assertEqual(len(got), 4)                                     # la unidad: sus subgrupos van con ella

    def test_fanotify_lets_the_kernel_decide_for_protected_services(self):
        pol = gate.Policy({"gate": {"mode": "prevent"}})
        svc = {"kind": "service", "unit": "nginx.service", "cgroup": "system.slice/nginx.service"}
        shm = {"kind": "tmpfs", "name": "/dev/shm", "fs": "tmpfs", "dev": 25}
        ids = {"system.slice/nginx.service": 501}
        svc["cgroup"] = "system.slice/nginx.service/workers/w3"               # un subgrupo de la unidad
        with mock.patch.object(gate, "who", lambda pid: dict(svc)):
            deny, _why, _w = gate.decide("/dev/shm/x", 1, shm, pol)
            self.assertTrue(deny)
            with mock.patch.object(gate, "_cgroup_id", lambda cg: ids.get(cg)):
                deny, _why, w = gate.decide("/dev/shm/x", 1, shm, pol, kernel_cgroups={501}, kernel_devs={25})
                self.assertFalse(deny)                                    # la unidad, no el subgrupo
                self.assertTrue(w["kernel"])
                deny, _why, _w = gate.decide("/var/tmp/x", 1, {"kind": "dir", "name": "/var/tmp"}, pol,
                                             kernel_cgroups={501}, kernel_devs={25})
                self.assertTrue(deny)                                     # fuera de un tmpfs, sigue fanotify
                ramfs = {"kind": "tmpfs", "name": "/tmp", "fs": "ramfs", "dev": 31}
                deny, _why, _w = gate.decide("/tmp/x", 1, ramfs, pol, kernel_cgroups={501}, kernel_devs={25})
                self.assertTrue(deny)                                     # revisión: ramfs (o fuera del mapa)
            # revisión: un servicio reiniciado tiene otro cgroup que el núcleo aún no conoce: decide fanotify
            with mock.patch.object(gate, "_cgroup_id", lambda cg: 777):
                deny, _why, _w = gate.decide("/dev/shm/x", 1, shm, pol, kernel_cgroups={501}, kernel_devs={25})
                self.assertTrue(deny)

    def test_known_bad_hashes_stay_with_fanotify(self):
        pol = gate.Policy({"gate": {"mode": "prevent", "deny_sha256": ["ab" * 32]}})
        with mock.patch.object(gate, "who", lambda pid: {"kind": "service", "unit": "nginx.service"}), \
                mock.patch.object(pol, "sha256", lambda fd: "ab" * 32):
            deny, _why, w = gate.decide("/dev/shm/x", 1, {"kind": "tmpfs", "fs": "tmpfs", "dev": 25}, pol, fd=5,
                                        kernel_cgroups={501}, kernel_devs={25})
        self.assertTrue(deny)
        self.assertEqual(w["rule"], "hash")

    def test_a_global_allow_added_later_hands_back_to_fanotify(self):
        """Revisión: con el backend ya cargado, un permiso sin servicio no tenía efecto (el núcleo seguía negando)."""
        closed = []
        g = gate.Gate.__new__(gate.Gate)
        g.cfg = {"gate": {"mode": "prevent", "backend": "bpf-lsm", "allow": [{"path": "/dev/shm/legit"}]}}
        g.policy, g.mode, g.root, g.bpf_why = gate.Policy(g.cfg), "prevent", "", None
        g.bpf = mock.Mock(close=lambda: closed.append(1))
        g.bpf_sync()
        self.assertEqual(closed, [1])
        self.assertIsNone(g.bpf)
        self.assertIn("--unit", g.bpf_why)

    def test_kernel_zones_are_tmpfs_only_and_the_usual_ones_first(self):
        zones = {5: {"kind": "tmpfs", "fs": "tmpfs", "path": "/run/user/1000"},
                 6: {"kind": "tmpfs", "fs": "ramfs", "path": "/mnt/ram"},
                 7: {"kind": "tmpfs", "fs": "tmpfs", "path": "/dev/shm"},
                 8: {"kind": "tmpfs", "fs": "tmpfs", "path": "/srv/scratch"},
                 9: {"kind": "container", "path": "/var/lib/docker/x"}}
        self.assertEqual(gate.kernel_zone_devs(zones), [7, 5, 8])

    def test_kernel_dev(self):
        self.assertEqual(bpflsm.kernel_dev(os.makedev(0, 25)), 25)
        self.assertEqual(bpflsm.kernel_dev(os.makedev(8, 1)), (8 << 20) | 1)
        self.assertEqual(bpflsm.kernel_dev(os.makedev(0, 300)), 300)

    def test_kernel_denials_get_their_path_off_the_hot_loop(self):
        f = self.d / "shm" / "payload"
        f.parent.mkdir()
        f.write_text("x")
        items = gate._kernel_paths([{"backend": "bpf-lsm", "path": None, "ino": f.stat().st_ino,
                                     "tops": [str(self.d / "shm")]}])
        self.assertEqual(items[0]["path"], str(f))
        self.assertNotIn("tops", items[0])

    def test_the_backend_refuses_global_allows_and_reports_why(self):
        g = gate.Gate.__new__(gate.Gate)
        g.cfg = {"gate": {"mode": "prevent", "backend": "bpf-lsm", "allow": [{"path": "/dev/shm/build-*"}]}}
        g.policy, g.mode, g.root, g.bpf, g.bpf_why = gate.Policy(g.cfg), "prevent", "", None, None
        with mock.patch.object(bpflsm, "available", lambda: (True, "bpf")):
            g.bpf_sync()
        self.assertIsNone(g.bpf)
        self.assertIn("--unit", g.bpf_why)
        g.mode = "observe"
        g.bpf_sync()
        self.assertIn("prevent", g.bpf_why)

    def test_available_explains_the_boot_parameter(self):
        p = self.d / "lsm"
        p.write_text("lockdown,capability,yama,apparmor")
        from arx.modules import hookmode    # sin bpf en la lista y sin poder de la otra forma (el BTF no lo es)
        with mock.patch.object(bpflsm, "LSM_LIST", str(p)), mock.patch.object(bpflsm, "BTF_PATH", str(p)), \
                mock.patch.dict(hookmode._decided, clear=True), mock.patch.object(hookmode, "_set_pinned", lambda _b: False), \
                mock.patch.object(hookmode.platform, "machine", lambda: "x86_64"), mock.patch.object(os, "geteuid", lambda: 0):
            ok, why = bpflsm.available()
        self.assertFalse(ok)
        self.assertIn("not BTF", why)
        self.assertIn("lsm=lockdown,capability,yama,apparmor,landlock,bpf", why)   # 0.1.2 (O5): conserva landlock

    def test_what_the_kernel_did_not_take_starts_with_its_reason(self):
        log = b"0: (bf) r6 = r1\n1: (79) r7 = *(u64 *)(r6 +0)\nR7 invalid mem access 'scalar'\n" \
              b"processed 2 insns (limit 1000000) max_states_per_insn 0 total_states 0\n\n"
        e = bpflsm.verifier_error(PermissionError(13, "Permission denied"), log)
        self.assertIsInstance(e, bpflsm.BpfError)
        self.assertEqual((e.errno, e.strerror.split(" \u00b7 ")[0]), (13, "Permission denied: R7 invalid mem access 'scalar'"))
        self.assertIn("r6 = r1", str(e))
        self.assertEqual(e.verifier_log, log.decode().strip())
        long = b"".join(b"%d: (b7) r0 = 0\n" % i for i in range(5000)) + b"BPF program is too large\n"
        got = bpflsm.verifier_error(OSError(7, "Argument list too long"), long).strerror
        self.assertTrue(got.startswith("Argument list too long: BPF program is too large \u00b7 "))
        self.assertLess(len(got), 2100)
        self.assertEqual(bpflsm.verifier_error(OSError(1, "Operation not permitted"), b"").strerror, "Operation not permitted")

    def test_the_reason_when_the_kernel_explains_it_at_length_after(self):
        log = b"0: (79) r1 = *(u64 *)(r7 +48)\n1: (79) r2 = *(u64 *)(r1 +64)\nR1 invalid mem access 'trusted_ptr_or_null_'\n\n" \
              b"Verification failed: Register Type Safety: Invalid dereference\n\nReason:\n  R1 may be NULL here.\n\n" \
              b"Suggestion:\n  Add a NULL check before the access.\n\nprocessed 2 insns (limit 1000000)\n"
        e = bpflsm.verifier_error(PermissionError(13, "Permission denied"), log)
        self.assertEqual(e.strerror.split(" \u00b7 ")[0], "Permission denied: R1 invalid mem access 'trusted_ptr_or_null_'")
        self.assertNotIn("Suggestion", str(e))
        self.assertIn("Suggestion", e.verifier_log)                          # entero, en su registro
        for before in (b"", b"processed 2 insns (limit 1000000)\n"):   # sin más motivo que el de la explicación
            alone = before + b"Verification failed: Program Too Large\nprocessed 2 insns (limit 1000000)\n"
            self.assertIn("Program Too Large", bpflsm.verifier_error(OSError(7, "x"), alone).strerror)

    def loading(self, answers, load=None):
        """prog_load con un núcleo que contesta eso, una respuesta por petición: [(nivel del registro, su tamaño)]."""
        import ctypes
        asked = []

        def _sys(cmd, attr):
            if cmd == bpflsm.BPF_OBJ_GET_INFO_BY_FD:         # qué programa es, ya cargado
                raise bpflsm.BpfError(9, "")
            self.assertEqual((cmd, attr[48:64].rstrip(b"\0")), (bpflsm.BPF_PROG_LOAD, b"arx_x"))
            level, size, buf = struct.unpack_from("<IIQ", attr, 24)
            asked.append((level, size))
            got = answers.pop(0)
            if isinstance(got, int):
                return got
            if buf:
                ctypes.memmove(buf, got[1] + b"\0", len(got[1]) + 1)
            raise bpflsm.BpfError(got[0], os.strerror(got[0]))
        with mock.patch.object(bpflsm, "_sys", _sys):
            try:
                return (load or (lambda: bpflsm.prog_load(b"\0" * 16, 7, b"arx_x")))(), asked
            except bpflsm.BpfError as e:
                return e, asked

    def test_a_program_is_asked_without_the_log_and_with_it_only_to_say_why(self):
        self.assertEqual(self.loading([5]), ((5, ""), [(0, 0)]))
        e, asked = self.loading([(13, b""), (28, b"0: (bf) r6 = r1\nR7 invalid mem access 'scalar'\n")])
        self.assertEqual(asked, [(0, 0), (1, bpflsm.LOG_SIZE)])
        self.assertEqual(e.errno, 13)                       # lo que dijo la primera vez, no que el registro no cupo
        self.assertTrue(e.strerror.startswith("Permission denied: R7 invalid mem access 'scalar'"), e.strerror)
        self.assertEqual(self.loading([(11, b""), 6]), ((6, ""), [(0, 0), (1, bpflsm.LOG_SIZE)]))    # y si entonces entra, vale
        from arx.modules import kshield
        got, asked = self.loading([8], lambda: kshield._raw_load(b"\0" * 16, b"arx_x"))
        self.assertEqual((got, asked), (8, [(0, 0)]))

    def test_protect_keeps_the_kernel_map_in_step(self):
        calls = []
        e = bpflsm.Enforcer.__new__(bpflsm.Enforcer)
        e.protect_fd, e.protected = 7, {}
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls.append(("+", struct.unpack("<Q", k)[0]))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: calls.append(("-", struct.unpack("<Q", k)[0]))):
            e.protect({1: "a.service", 2: "b.service"})
            e.protect({2: "b.service", 3: "c.service"})
        self.assertEqual(calls, [("+", 1), ("+", 2), ("-", 1), ("+", 3)])
        self.assertEqual(e.protected, {2: "b.service", 3: "c.service"})

    def test_path_of_an_inode(self):
        f = self.d / "shm" / "deep" / "x"
        f.parent.mkdir(parents=True)
        f.write_text("x")
        self.assertEqual(gate._path_of_inode(f.stat().st_ino, [str(self.d / "shm")]), str(f))
        self.assertIsNone(gate._path_of_inode(1, [str(self.d / "shm")]))


if __name__ == "__main__":
    unittest.main()

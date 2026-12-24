"""0.1.2 · cgvista: el árbol de cgroups se lee desde un descriptor de su raíz (arx.cgroupfs), lo protegido no se quita
con una vista que no se puede comprobar, y el núcleo niega montar encima de lo de las unidades de Arx desde los espacios
de montajes que importan.

Sin núcleo: árboles en un directorio temporal, el programa de montaje en el intérprete por bytes de
test_0112_setlinks y bpf(2) simulado para la carga.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_0112_lanzamiento_setattr import run_prog  # noqa: E402
from test_0112_setlinks import ByteVM  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402

from arx import cgroupfs  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402


class _Tree(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.sl = os.path.join(self.d, "system.slice")
        for unit in ("arx.service", "arx-gate.service"):
            os.makedirs(os.path.join(self.sl, unit))
            for name in ("cgroup.kill", "cgroup.procs", "memory.max"):
                with open(os.path.join(self.sl, unit, name), "w") as f:
                    f.write("10\n" if name == "cgroup.procs" else "")
        for d in (self.d, self.sl):
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        p = mock.patch.object(selfprotect.vitals, "slice_writer", lambda **k: None)
        p.start()
        self.addCleanup(p.stop)

    def ino(self, *parts):
        return os.stat(os.path.join(self.d, *parts)).st_ino


class TheRootOfTheTree(_Tree):
    def test_paths_are_resolved_beneath_it(self):
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        self.assertEqual(r.stat("system.slice/arx.service").st_ino, self.ino("system.slice", "arx.service"))
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")
        self.assertIn(("arx.service", True), r.listdir("system.slice"))
        up = cgroupfs.Root(self.sl, magic=None)
        self.addCleanup(up.close)
        with self.assertRaises(OSError):
            up.stat("../cgroup.controllers")                       # existe, pero fuera de la raíz
        with self.assertRaises(OSError):
            up.read("../cgroup.controllers")

    def test_no_symbolic_links(self):
        os.symlink(os.path.join(self.sl, "arx.service"), os.path.join(self.sl, "link.service"))
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        with self.assertRaises(OSError):
            r.read("system.slice/link.service/cgroup.procs")
        os.symlink("cgroup.procs", os.path.join(self.sl, "arx.service", "alias"))
        with self.assertRaises(OSError):
            r.read("system.slice/arx.service/alias")               # tampoco el último

    def test_it_has_to_be_cgroup2_and_the_real_root(self):
        with self.assertRaises(cgroupfs.ViewError):
            cgroupfs.Root(self.d)                                   # un directorio temporal no es cgroup2
        with mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            with self.assertRaises(cgroupfs.ViewError):
                cgroupfs.Root(self.d, host_root="")                 # su inodo no es el de la raíz del árbol
            with mock.patch.object(cgroupfs, "CGROUP2_ROOT_INO", os.stat(self.d).st_ino):
                cgroupfs.Root(self.d, host_root="").close()
                real_stat = os.stat
                other = SimpleNamespace(st_dev=os.stat(self.d).st_dev + 1)
                with mock.patch.object(cgroupfs.os, "stat",
                                       lambda p, *a, **k: other if p == "/h" + os.path.abspath(self.d)
                                       else real_stat(p, *a, **k)):
                    with self.assertRaises(cgroupfs.ViewError):
                        cgroupfs.Root(self.d, host_root="/h")       # no es el árbol de cgroups de PID 1
                cgroupfs.Root(self.d, host_root="/sin-pid1").close()   # sin poder mirarlo: como antes
                open(os.path.join(self.d, "cgroup.events"), "w").close()   # la raíz de un espacio de nombres de cgroups
                with self.assertRaises(cgroupfs.ViewError):
                    cgroupfs.Root(self.d, host_root="")

    def test_the_walk_lists_files_and_goes_down(self):
        os.makedirs(os.path.join(self.sl, "arx.service", "sub"))
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        got = dict(r.walk("system.slice/arx.service"))
        self.assertIn("cgroup.kill", got["system.slice/arx.service"])
        self.assertIn("system.slice/arx.service/sub", got)


class WithoutOpenat2(_Tree):
    """RestrictSUIDSGID= deja openat2 en ENOSYS (seccomp no puede mirar el modo dentro de struct open_how): entonces,
    componente a componente y sin pasar por ningún punto de montaje de mountinfo."""

    def root(self, points):
        info = os.path.join(self.d, "mountinfo")
        with open(info, "w") as f:
            for i, p in enumerate(points):
                f.write(f"{30 + i} 1 0:{40 + i} / {p.replace(' ', chr(92) + '040')} rw - cgroup2 cgroup2 rw\n")
        p = mock.patch.object(cgroupfs, "MOUNTINFO", info)
        p.start()
        self.addCleanup(p.stop)
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        r.openat2 = False
        r._below = (0.0, None)
        return r

    def test_the_mount_points_of_mountinfo(self):
        info = os.path.join(self.d, "mi")
        with open(info, "w") as f:
            f.write("36 25 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
                    "40 36 0:44 / /sys/fs/cgroup/a\\040b rw - tmpfs none rw\n")
        self.assertEqual(cgroupfs.mount_points(info), ["/sys/fs/cgroup", "/sys/fs/cgroup/a b"])
        self.assertIsNone(cgroupfs.mount_points(os.path.join(self.d, "nada")))

    def test_nothing_is_read_across_a_mount_point(self):
        r = self.root([self.d, os.path.join(self.sl, "arx.service")])
        self.assertTrue(r.checkable())
        self.assertEqual(r.mounts_below(), {"system.slice/arx.service"})
        for read in (lambda: r.stat("system.slice/arx.service"), lambda: r.read("system.slice/arx.service/cgroup.procs"),
                     lambda: r.listdir("system.slice/arx.service")):
            with self.assertRaises(cgroupfs.ViewError):
                read()
        self.assertEqual(r.read("system.slice/arx-gate.service/cgroup.procs"), b"10\n")   # lo de al lado, sí

    def test_a_mount_higher_up_the_way(self):
        r = self.root([self.sl])
        with self.assertRaises(cgroupfs.ViewError):
            r.read("system.slice/arx.service/cgroup.procs")
        with self.assertRaises(cgroupfs.ViewError):
            r.stat("system.slice/arx.service")

    def test_with_the_mount_of_each_descriptor_it_can(self):
        """Sin mountinfo pero con el mnt_id de cada descriptor (paso a paso, cada uno del montaje de la raíz)."""
        r = self.root([])
        os.unlink(os.path.join(self.d, "mountinfo"))
        r._below = (0.0, None)
        r.mnt = 1
        self.assertTrue(r.checkable())

    def test_a_space_in_the_mount_point(self):
        os.makedirs(os.path.join(self.sl, "a b"))
        r = self.root([os.path.join(self.sl, "a b")])
        with self.assertRaises(cgroupfs.ViewError):
            r.listdir("system.slice/a b")

    def test_without_mountinfo_it_cannot_be_checked(self):
        r = self.root([])
        os.unlink(os.path.join(self.d, "mountinfo"))
        r._below = (0.0, None)
        r.mnt = None                                                   # ni el montaje de cada descriptor
        self.assertFalse(r.checkable())
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")   # se lee, pero sin comprobar
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        self.assertFalse(selfprotect._cgfiles_view["verified"])

    def test_the_view_says_it(self):
        r = self.root([os.path.join(self.sl, "arx.service")])
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        self.assertEqual((selfprotect._cgfiles_view["units"], selfprotect._cgfiles_view["verified"]),
                         (("arx-gate.service",), True))


class WhatTheGateProtects(_Tree):
    def test_the_same_inodes_as_before(self):
        got = selfprotect._arx_cgfiles(self.sl)
        self.assertEqual(got[self.ino("system.slice", "arx.service")], bpflsm.ROLE_GUARD)
        self.assertEqual(got[self.ino("system.slice", "arx.service", "cgroup.kill")], bpflsm.ROLE_GUARD)
        self.assertEqual(got[self.ino("system.slice", "arx.service", "memory.max")], bpflsm.ROLE_LIMITS)
        self.assertNotIn(self.ino("system.slice", "arx.service", "cgroup.procs"), got)
        self.assertEqual(selfprotect._cgfiles_view["units"], ("arx.service", "arx-gate.service"))

    def test_members_and_tree_from_the_root(self):
        self.assertEqual(selfprotect._cgroup_members("arx.service", self.sl), [10])
        tree = selfprotect._cgroup_tree("arx.service", self.sl)
        self.assertEqual(list(tree.values()), [[10]])
        self.assertTrue(list(tree)[0].endswith("system.slice/arx.service"))

    def test_the_birth_of_the_unit_from_the_root(self):
        os.utime(os.path.join(self.sl, "arx.service"), ns=(5_000_000_000, 5_000_000_000))
        with mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "CGROUP_ROOT", os.path.join(self.d, "none")):
            self.assertEqual(selfprotect._cgroup_born("arx.service"), 5.0)

    def test_the_birth_comes_from_the_opened_root_not_from_the_path(self):
        """Lo que hay en la ruta (aquí, otro árbol) no cuenta: la hora sale de la raíz abierta."""
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        os.makedirs(os.path.join(other, "system.slice", "arx.service"))
        os.utime(os.path.join(other, "system.slice", "arx.service"), ns=(7_000_000_000, 7_000_000_000))
        os.utime(os.path.join(self.sl, "arx.service"), ns=(5_000_000_000, 5_000_000_000))
        r = cgroupfs.Root(other, magic=None)
        self.addCleanup(r.close)
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            self.assertEqual(selfprotect._cgroup_born("arx.service"), 7.0)

    def test_the_root_of_the_real_tree_is_opened_once(self):
        opened = []

        class R:
            def __init__(self, path, magic=cgroupfs.CGROUP2_SUPER_MAGIC, clone=False):
                opened.append((path, clone))
                self.path, self.fd = path, 3
        selfprotect._cgroot.update(root=None, why=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None})
        with mock.patch.object(cgroupfs, "Root", R):
            self.assertIs(selfprotect._cg_root(), selfprotect._cg_root())
        self.assertEqual(opened, [(selfprotect.CGROUP_ROOT, True)])      # su copia separada

    def test_a_hybrid_tree_uses_its_unified_root(self):
        def root(path, magic=cgroupfs.CGROUP2_SUPER_MAGIC, clone=False):
            if not path.endswith("unified"):
                raise cgroupfs.ViewError(18, "not cgroup2", path)
            return mock.Mock(path=path, fd=3)
        selfprotect._cgroot.update(root=None, why=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None})
        with mock.patch.object(cgroupfs, "Root", root):
            self.assertTrue(selfprotect._cg_root().path.endswith("/unified"))


class NothingIsRemovedWithAViewThatCannotBeChecked(_Tree):
    def sg(self, cgfiles):
        calls = {"del": [], "upd": []}
        fake = mock.Mock(cgfiles=dict(cgfiles), files_fd=1)
        with mock.patch.object(bpflsm, "map_delete", lambda fd, key: calls["del"].append(struct.unpack("<Q", key)[0])), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls["upd"].append(struct.unpack("<Q", k)[0])):
            yield fake, calls

    def test_keep_adds_and_does_not_remove(self):
        for fake, calls in self.sg({1: 1, 2: 2}):
            bpflsm.SelfGuard.protect_files(fake, {3: 1}, keep=True)
            self.assertEqual(calls["del"], [])
            self.assertEqual(sorted(fake.cgfiles), [1, 2, 3])
        for fake, calls in self.sg({1: 1, 2: 2}):
            bpflsm.SelfGuard.protect_files(fake, {3: 1})                  # con una vista buena: exactamente esos
            self.assertEqual(sorted(calls["del"]), [1, 2])

    def complete(self, view, active):
        selfprotect._cgfiles_view.update(view)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        with mock.patch.object(selfprotect, "_systemd_show",
                               lambda unit, props: {"ActiveState": "active" if unit in active else "inactive",
                                                    "MainPID": "0"}):
            return selfprotect.cgfiles_complete()

    def test_when_the_view_is_complete(self):
        both = ("arx.service", "arx-gate.service")
        self.assertTrue(self.complete({"units": both, "verified": True, "real": True}, both))
        self.assertFalse(self.complete({"units": both, "verified": False, "real": True}, both))   # sin openat2
        self.assertFalse(self.complete({"units": ("arx-gate.service",), "verified": True, "real": True}, both))
        self.assertTrue(self.complete({"units": ("arx-gate.service",), "verified": True, "real": True},
                                      ("arx-gate.service",)))               # el guardián parado: no falta
        self.assertTrue(self.complete({"units": (), "verified": False, "real": False}, both))   # un árbol de prueba

    def test_the_gate_keeps_with_an_incomplete_view(self):
        k = selfprotect.Keeper({})
        calls = []
        k.sg = mock.Mock(mounts_guarded=[], protect_files=lambda files, keep=False: calls.append(keep))
        for complete in (True, False):
            with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None, **kw: {1: 1}), \
                    mock.patch.object(selfprotect, "cgfiles_complete", lambda c=complete: c):
                k._sync_cgfiles({})
        self.assertEqual(calls, [False, True])

    def test_said_once_when_it_lasts(self):
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update(units=("arx-gate.service",), verified=True, real=True)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            k._cgview_event(True, now=100.0)
            k._cgview_event(True, now=100.0 + selfprotect.CGVIEW_TELL_S - 1)
            self.assertEqual([e for e in k.events if e["action"] == "self_cgroup_view"], [])
            k._cgview_event(True, now=100.0 + selfprotect.CGVIEW_TELL_S + 1)
            k._cgview_event(True, now=100.0 + 2 * selfprotect.CGVIEW_TELL_S)
        ev = [e for e in k.events if e["action"] == "self_cgroup_view"]
        self.assertEqual([e["missing"] for e in ev], [["arx-dnsearly.service", "arx.service"]])
        self.assertEqual(selfprotect.findings(ev)[0]["sev"], "high")
        k._cgview_event(False, now=500.0)
        self.assertFalse(k._cgview["told"])                                 # vuelve a estar bien: otro episodio


OFF = {"p_dentry": 8, "d_inode": 48, "nsproxy": 100, "mnt_ns": 16, "mntns_inum": 8, "i_sb": 40, "s_magic": 96,
       "i_ino": 64}
MAPS = {"protect": 3, "state": 4, "tries": 5, "files": 6, "mnts": 7, "mntns": 8}
KEYS = {"protect": 4, "state": 4, "tries": 4, "files": 8, "mnts": 8, "mntns": 4}
UNIT_DIR, ROOT_DIR, OTHER, HOST_NS, UNIT_NS = 7001, 7100, 9999, 4026531841, 4026532999
GUARD, ROOT = 500, 4242


class TheMountProgram(unittest.TestCase):
    def kernel(self, pid, ino=UNIT_DIR, magic=bpflsm.CGROUP2_MAGIC, ns=HOST_NS, arg=1, nsproxy=True):
        tables = {"protect": {struct.pack("<I", GUARD): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "files": {struct.pack("<Q", UNIT_DIR): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "mnts": {struct.pack("<Q", ROOT_DIR): struct.pack("<I", bpflsm.ROLE_SLICE_LIMITS)},
                  "mntns": {struct.pack("<I", HOST_NS): struct.pack("<I", 1)},
                  "state": {struct.pack("<I", 0): struct.pack("<QQ", 0, 0)}}
        task, nsp, mntns = 0x6000, 0x6100, 0x6200
        vm = ByteVM(MAPS, tables, KEYS, pid, task=[task])
        base = vm.helper
        vm.helper = lambda n, r: (NOW if n == bpflsm.HELPER_KTIME else
                                  task if n == bpflsm.HELPER_CURRENT_TASK_BTF else base(n, r))
        ctx, path, dentry, inode, sb = 0x1000, 0x1800, 0x2000, 0x3000, 0x4000
        vm.put(task + OFF["nsproxy"], 8, nsp if nsproxy else 0)
        vm.put(nsp + OFF["mnt_ns"], 8, mntns)
        vm.put(mntns + OFF["mntns_inum"], 4, ns)
        vm.put(ctx + 8 * arg, 8, path)
        vm.put(path + OFF["p_dentry"], 8, dentry)
        vm.put(dentry + OFF["d_inode"], 8, inode)
        vm.put(inode + OFF["i_sb"], 8, sb)
        vm.put(inode + OFF["i_ino"], 8, ino)
        vm.put(sb + OFF["s_magic"], 8, magic)
        code = bpflsm.mount_program(OFF, *(MAPS[k] for k in ("protect", "state", "tries", "files", "mnts", "mntns")),
                                    arg)
        return run_prog(code, ctx, vm), tables

    def test_root_cannot_mount_over_the_unit_or_the_tree(self):
        self.assertEqual(self.kernel(ROOT)[0], "deny")
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR)[0], "deny")
        self.assertIn(bpflsm.try_key(ROOT, bpflsm.MOUNT_MARK), self.kernel(ROOT)[1].get("tries", {}))

    def test_it_is_said_as_a_mount(self):
        """Lo que se anota es un montaje (MOUNT_MARK), no un fichero de control (CG_MARK)."""
        code = bpflsm.mount_program(OFF, 3, 4, 5, 6, 7, 8, 1)
        marks = {imm for op, regs, _o, imm in (struct.unpack_from("<BBhi", code, k) for k in range(0, len(code), 8))
                 if op == 0xB7 and regs & 0xF == 7}
        self.assertEqual(marks, {bpflsm.MOUNT_MARK})
        f = selfprotect.findings([{"at": 0, "action": "self_denied", "sender": ROOT, "comm": "mount", "uid": 0,
                                   "sig": bpflsm.MOUNT_MARK, "n": 1, "target": UNIT_DIR}])
        self.assertIn("montar algo encima del árbol de cgroups de Arx", f[0]["detail"])
        self.assertEqual(f[0]["sev"], "crit")

    def test_both_hooks_by_the_position_of_the_target(self):
        for arg in (0, 1):
            self.assertEqual(self.kernel(ROOT, arg=arg)[0], "deny", arg)

    def test_what_is_allowed(self):
        self.assertEqual(self.kernel(GUARD)[0], "allow")                     # Arx
        self.assertEqual(self.kernel(1, ino=ROOT_DIR)[0], "allow")           # pid 1, con el rol que puede tocar
        self.assertEqual(self.kernel(ROOT, ns=UNIT_NS)[0], "allow")          # una unidad que se prepara, un contenedor
        self.assertEqual(self.kernel(ROOT, ino=OTHER)[0], "allow")
        self.assertEqual(self.kernel(ROOT, magic=0xEF53)[0], "allow")
        self.assertEqual(self.kernel(ROOT, nsproxy=False)[0], "allow")       # una tarea que sale


NOW = 5_000_000_000


class TheGateLoadsIt(unittest.TestCase):
    BASE = {"kill": 1, "ptrace": 2, "open": 3, "tgid": 2000, "f_mode": 20, "f_inode": 32, "i_sb": 40, "i_ino": 64,
            "s_magic": 96, "s_dev": 16, **{k: 8 for k in bpflsm.MOUNT_KEYS}}

    def guard(self, off):
        loaded = []
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "self_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 100), \
                mock.patch.object(bpflsm, "prog_load", lambda code, hook, name: (loaded.append((name, hook)) or 200,
                                                                                   "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: 300):
            g = bpflsm.SelfGuard(f.name)
        return g, loaded

    def test_with_both_hooks(self):
        g, loaded = self.guard({**self.BASE, "mount": 11, "mount_arg": 1, "move_mount": 12, "move_mount_arg": 1})
        self.assertIn((b"arx_self_mount", 11), loaded)
        self.assertIn((b"arx_self_move_m", 12), loaded)
        self.assertEqual(g.mounts_guarded, ["mount", "move_mount"])

    def test_without_them_the_rest_goes_on(self):
        g, loaded = self.guard({**self.BASE, "mount": None, "mount_arg": None, "move_mount": None,
                                "move_mount_arg": None})
        self.assertEqual(g.mounts_guarded, [])
        self.assertIsNone(g.mnts_fd)

    def test_the_maps_follow_what_the_gate_says(self):
        g, _loaded = self.guard({**self.BASE, "mount": 11, "mount_arg": 1, "move_mount": None,
                                 "move_mount_arg": None})
        ops = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: ops.append(("+", fd, k))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: ops.append(("-", fd, k))):
            g.protect_mounts({ROOT_DIR: 2}, [HOST_NS])
            g.protect_mounts({ROOT_DIR: 2}, [HOST_NS, UNIT_NS])
            g.protect_mounts({}, [UNIT_NS])
        self.assertEqual([o[0] for o in ops], ["+", "+", "+", "-", "-"])


class WhereTheTargetIs(unittest.TestCase):
    def btf(self, mount_params, move_params):
        b = BTFBuilder()
        u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        ptr = b.add("", 2, 0, u64)
        b.struct_("task_struct", 4096, [("tgid", u64, 2000 * 8), ("nsproxy", ptr, 1500 * 8)])
        b.struct_("file", 256, [("f_mode", u64, 20 * 8), ("f_inode", ptr, 32 * 8)])
        b.struct_("inode", 256, [("i_sb", ptr, 40 * 8), ("i_ino", u64, 64 * 8)])
        b.struct_("super_block", 256, [("s_dev", u64, 16 * 8), ("s_magic", u64, 96 * 8)])
        b.struct_("dentry", 256, [("d_inode", ptr, 48 * 8)])
        b.struct_("path", 16, [("mnt", ptr, 0), ("dentry", ptr, 8 * 8)])
        b.struct_("nsproxy", 64, [("mnt_ns", ptr, 24 * 8)])
        b.struct_("ns_common", 24, [("inum", u64, 16 * 8)])
        nsc = b.n
        b.struct_("mnt_namespace", 256, [("ns", nsc, 0)])
        for name in bpflsm.SELF_HOOKS:
            b.add(name, 12, 0, b.add("", 13, 0, 0))
        for hook, params in (("bpf_lsm_sb_mount", mount_params), ("bpf_lsm_move_mount", move_params)):
            proto = b.add("", 13, len(params), 0, b"".join(struct.pack("<II", b.s(p), ptr) for p in params))
            b.add(hook, 12, 0, proto)
        return bpflsm.BTF(b.blob())

    def test_from_the_names_of_the_btf(self):
        off = bpflsm.self_offsets(self.btf(["dev_name", "path", "type", "flags", "data"], ["from_path", "to_path"]))
        self.assertEqual((off["mount_arg"], off["move_mount_arg"]), (1, 1))
        self.assertEqual((off["p_dentry"], off["nsproxy"], off["mnt_ns"], off["mntns_inum"]), (8, 1500, 24, 16))
        off = bpflsm.self_offsets(self.btf(["path", "dev_name"], ["to_path", "from_path"]))
        self.assertEqual((off["mount_arg"], off["move_mount_arg"]), (0, 0))


if __name__ == "__main__":
    unittest.main()

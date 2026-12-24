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
            cgroupfs.Root(self.d).close()
            open(os.path.join(self.d, "cgroup.events"), "w").close()   # la raíz de un espacio de nombres de cgroups
            with self.assertRaises(cgroupfs.ViewError):
                cgroupfs.Root(self.d)

    def test_the_walk_lists_files_and_goes_down(self):
        os.makedirs(os.path.join(self.sl, "arx.service", "sub"))
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        got = dict(r.walk("system.slice/arx.service"))
        self.assertIn("cgroup.kill", got["system.slice/arx.service"])
        self.assertIn("system.slice/arx.service/sub", got)


class WithoutOpenat2(_Tree):
    """RestrictSUIDSGID= deja openat2 en ENOSYS (seccomp no puede mirar el modo dentro de struct open_how): entonces,
    componente a componente, cada descriptor del mismo montaje que la raíz (rev-cgvista C1: su mnt_id, no mountinfo)."""

    def root(self, mounted=(), ids=True):
        """Una raíz por ruta sin openat2; `mounted`: directorios con otro montaje encima (otro mnt_id, mismo st_dev:
        un bind de cgroup2)."""
        other = {os.stat(os.path.join(self.d, m)).st_ino for m in mounted}

        def mnt_id(fd):
            return (2 if os.fstat(fd).st_ino in other else 1) if ids else None
        p = mock.patch.object(cgroupfs, "mnt_id", mnt_id)
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(cgroupfs.Root, "_probe", lambda self: False):
            r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        return r

    def test_nothing_is_read_across_a_mount(self):
        r = self.root(["system.slice/arx.service"])
        self.assertEqual((r.how, r.checkable()), ("mnt_id", True))
        for read in (lambda: r.stat("system.slice/arx.service"), lambda: r.read("system.slice/arx.service/cgroup.procs"),
                     lambda: r.listdir("system.slice/arx.service")):
            with self.assertRaises(cgroupfs.ViewError):
                read()
        self.assertEqual(r.read("system.slice/arx-gate.service/cgroup.procs"), b"10\n")   # lo de al lado, sí

    def test_a_mount_higher_up_the_way(self):
        r = self.root(["system.slice"])
        with self.assertRaises(cgroupfs.ViewError):
            r.read("system.slice/arx.service/cgroup.procs")
        with self.assertRaises(cgroupfs.ViewError):
            r.stat("system.slice/arx.service")

    def test_a_mount_on_a_file(self):
        r = self.root(["system.slice/arx.service/cgroup.kill"])
        with self.assertRaises(cgroupfs.ViewError):
            r.stat("system.slice/arx.service/cgroup.kill")
        with self.assertRaises(cgroupfs.ViewError):
            r.read("system.slice/arx.service/cgroup.kill")

    def test_another_filesystem_on_the_way(self):
        r = self.root()
        r.dev += 1   # lo que se abre no es del sistema de ficheros de la raíz
        for read in (lambda: r.read("system.slice/arx.service/cgroup.procs"),
                     lambda: r.stat("system.slice/arx.service"), lambda: r.listdir("system.slice")):
            with self.assertRaises(cgroupfs.ViewError):
                read()

    def test_without_the_mount_of_a_descriptor_it_cannot_be_checked(self):
        r = self.root(ids=False)
        self.assertEqual((r.how, r.checkable()), ("path", False))
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")   # se lee, pero sin comprobar
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        self.assertFalse(selfprotect._cgfiles_view["verified"])

    def test_the_view_says_it(self):
        r = self.root(["system.slice/arx.service"])
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        self.assertEqual((selfprotect._cgfiles_view["units"], selfprotect._cgfiles_view["verified"]),
                         (("arx-gate.service",), True))

    def test_the_mount_of_a_descriptor(self):
        if not sys.platform.startswith("linux"):
            self.assertIsNone(cgroupfs.mnt_id(0))
            return
        fd = os.open(self.d, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertIsInstance(cgroupfs.mnt_id(fd), int)


class Openat2Flags(unittest.TestCase):
    """rev-cgvista v1 y v2: las banderas de openat2 que hacen el trabajo, tal cual van al núcleo."""

    def test_the_resolve_flags(self):
        self.assertEqual((cgroupfs.RESOLVE_NO_XDEV, cgroupfs.RESOLVE_NO_MAGICLINKS, cgroupfs.RESOLVE_NO_SYMLINKS,
                          cgroupfs.RESOLVE_BENEATH), (0x01, 0x02, 0x04, 0x08))   # include/uapi/linux/openat2.h
        self.assertEqual(cgroupfs.RESOLVE, 0x0F)

    def test_what_goes_to_the_kernel(self):
        got = []

        class Lib:
            def syscall(self, nr, dirfd, path, how, size):
                got.append((nr.value, bytes(how.raw[:size.value])))
                return 7
        with mock.patch.object(cgroupfs.sys, "platform", "linux"), mock.patch.object(cgroupfs, "_lib", Lib):
            self.assertEqual(cgroupfs.openat2(3, "system.slice", os.O_RDONLY), 7)
        nr, how = got[0]
        self.assertEqual(nr, cgroupfs.SYS_OPENAT2)
        flags, mode, resolve = struct.unpack("<QQQ", how)
        self.assertEqual((flags & os.O_RDONLY, mode), (os.O_RDONLY, 0))
        self.assertTrue(resolve & 0x01 and resolve & 0x08, "sin cruzar montajes y sin salir de la raíz")


class AMountOfItsOwn(_Tree):
    """rev-cgvista C3: la raíz sale de un montaje propio sin colgar (fsopen + fsmount, o open_tree sin recursión): nada
    montado en ningún espacio de montajes lo tapa. Si el núcleo no puede, por su ruta."""

    def test_it_is_tried_first_for_the_real_tree(self):
        mounted = []

        def detached(path="/sys/fs/cgroup", fsmount_only=False, open_tree_only=False):
            mounted.append(1)
            return os.open(self.d, os.O_RDONLY), "fsmount"
        with mock.patch.object(cgroupfs, "detached_cgroup2", detached), \
                mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            r = cgroupfs.Root("/sys/fs/cgroup")
            self.addCleanup(r.close)
        self.assertEqual((mounted, r.how, r.detached, r.checkable()), ([1], "fsmount", True, True))
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")   # desde el montaje, no la ruta

    def test_without_it_by_its_path(self):
        def refused(path="/sys/fs/cgroup", fsmount_only=False, open_tree_only=False):
            raise OSError(1, "open_tree: Operation not permitted; fsmount: Operation not permitted")
        with mock.patch.object(cgroupfs, "detached_cgroup2", refused), \
                mock.patch.object(cgroupfs.Root, "_probe", lambda self: True):
            r = cgroupfs.Root(self.d, magic=None, detached=True)
            self.addCleanup(r.close)
        self.assertEqual((r.detached, r.how), (False, "openat2"))
        self.assertIn("Operation not permitted", r.why)

    def test_a_test_tree_is_opened_where_it_is(self):
        with mock.patch.object(cgroupfs, "detached_cgroup2", side_effect=AssertionError("no se monta nada")):
            r = cgroupfs.Root(self.d, magic=None)
            self.addCleanup(r.close)
        self.assertFalse(r.detached)

    def test_the_root_of_a_cgroup_namespace_is_not_taken(self):
        open(os.path.join(self.d, "cgroup.events"), "w").close()
        with mock.patch.object(cgroupfs, "detached_cgroup2", lambda path="", fsmount_only=False, open_tree_only=False: (os.open(self.d, os.O_RDONLY),
                                                                                    "fsmount" if fsmount_only else "open_tree")), \
                mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            with self.assertRaises(cgroupfs.ViewError):
                cgroupfs.Root("/sys/fs/cgroup")

    def test_open_tree_first_without_touching_the_options(self):
        """rev-cgvista2 (1): open_tree(OPEN_TREE_CLONE) de la ruta, sin AT_RECURSIVE; no pasa por montar cgroup2."""
        calls = []

        def sc(nr, *args):
            calls.append(nr)
            self.assertEqual(nr, cgroupfs.SYS_OPEN_TREE)
            self.assertEqual(args[1].value, b"/sys/fs/cgroup")
            self.assertEqual(args[2].value & 0x8001, 0x0001, "OPEN_TREE_CLONE sin AT_RECURSIVE")
            return 42
        with mock.patch.object(cgroupfs, "_syscall", sc):
            self.assertEqual(cgroupfs.detached_cgroup2(), (42, "open_tree"))
        self.assertEqual(calls, [cgroupfs.SYS_OPEN_TREE])

    def mountinfo(self, opts):
        info = os.path.join(self.d, "mountinfo")
        with open(info, "w") as f:
            f.write("25 1 0:23 / /sys rw,nosuid - sysfs sysfs rw\n")
            if opts is not None:
                f.write(f"30 25 0:27 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 {opts}\n")
        return mock.patch.object(cgroupfs, "MOUNTINFOS", (info,))

    def test_the_global_options(self):
        """Todas las del superbloque, sin lista cerrada, menos rw/ro y las que pone un LSM (rev-cgvista3; Rocky 9 añade
        seclabel)."""
        with self.mountinfo("rw,nsdelegate,memory_recursiveprot,seclabel,favordynmods,memory_nueva,"
                            "context=system_u:object_r:cgroup_t:s0"):
            self.assertEqual(cgroupfs.cgroup2_options(),
                             ["nsdelegate", "memory_recursiveprot", "favordynmods", "memory_nueva"])
            self.assertEqual(cgroupfs.cgroup2_mount()[0], "/sys/fs/cgroup")
        with self.mountinfo(None):
            self.assertIsNone(cgroupfs.cgroup2_options())

    def test_an_option_with_a_value_goes_as_a_string(self):
        got = []

        def sc(nr, *args):
            got.append((args[1].value, args[2].value, args[3].value if args[3] is not None else None))
            return 0
        with mock.patch.object(cgroupfs, "_syscall", sc):
            cgroupfs._set_flags(7, ["nsdelegate", "clave=valor"])
        self.assertEqual(got, [(cgroupfs.FSCONFIG_SET_FLAG, b"nsdelegate", None),
                               (cgroupfs.FSCONFIG_SET_STRING, b"clave", b"valor")])

    def test_fsmount_only_as_a_fallback_and_with_the_options_set(self):
        flags, calls = [], []

        def sc(nr, *args):
            calls.append(nr)
            if nr == cgroupfs.SYS_OPEN_TREE:
                raise OSError(1, "Operation not permitted")
            if nr == cgroupfs.SYS_FSOPEN:
                return 40
            if nr == cgroupfs.SYS_FSCONFIG and args[1].value == cgroupfs.FSCONFIG_SET_FLAG:
                flags.append(args[2].value.decode())
            if nr == cgroupfs.SYS_FSMOUNT:
                self.assertEqual(args[2].value & 0x0F, 0x0F, "de solo lectura, nosuid, nodev, noexec")
                return 41
            return 0
        cgroupfs._restored.clear()
        with self.mountinfo("rw,nsdelegate,memory_recursiveprot"), mock.patch.object(cgroupfs, "_syscall", sc), \
                mock.patch.object(cgroupfs.os, "close", lambda fd: None):
            self.assertEqual(cgroupfs.detached_cgroup2(), (41, "fsmount"))
        self.assertEqual(flags, ["nsdelegate", "memory_recursiveprot"], "las opciones activas, antes de crear")
        self.assertLess(calls.index(cgroupfs.SYS_FSCONFIG), calls.index(cgroupfs.SYS_FSMOUNT))
        self.assertEqual(cgroupfs._restored, [], "no cambiaron: nada que reponer")

    def test_if_they_changed_they_are_put_back_and_said(self):
        # antes, después, el punto de montaje para reponer y otra vez después de reponer
        seen = iter(["rw,nsdelegate,memory_recursiveprot", "rw", "rw", "rw,nsdelegate,memory_recursiveprot"])
        reconf, picked = [], []

        def sc(nr, *args):
            if nr == cgroupfs.SYS_OPEN_TREE:
                raise OSError(1, "Operation not permitted")
            if nr == cgroupfs.SYS_FSPICK:
                picked.append(args[1].value)
            if nr in (cgroupfs.SYS_FSOPEN, cgroupfs.SYS_FSPICK):
                return 40 if nr == cgroupfs.SYS_FSOPEN else 43
            if nr == cgroupfs.SYS_FSCONFIG and args[0].value == 43:
                reconf.append(args[1].value if args[1].value != cgroupfs.FSCONFIG_SET_FLAG
                              else args[2].value.decode())
            return 41 if nr == cgroupfs.SYS_FSMOUNT else 0
        cgroupfs._restored.clear()
        self.addCleanup(cgroupfs._restored.clear)

        def mount(paths=None):
            return "/sys/fs/cgroup/unified", cgroupfs._cg2_opts(next(seen))
        with mock.patch.object(cgroupfs, "cgroup2_mount", mount), mock.patch.object(cgroupfs, "_syscall", sc), \
                mock.patch.object(cgroupfs.os, "close", lambda fd: None):
            cgroupfs.detached_cgroup2()
        self.assertEqual(reconf, ["nsdelegate", "memory_recursiveprot", cgroupfs.FSCONFIG_CMD_RECONFIGURE])
        self.assertEqual(picked, [b"/sys/fs/cgroup/unified"], "en el cgroup2 que está montado (también en un híbrido)")
        self.assertEqual(cgroupfs._restored, [{"was": ["memory_recursiveprot", "nsdelegate"], "found": [],
                                                "restored": True}])
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update(units=("arx-gate.service",), verified=True, real=True, why=None)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {}):
            k._cgview_blind()
            k._cgview_blind()
        ev = [e for e in k.events if e["action"] == "self_cgroup_options"]
        self.assertEqual(len(ev), 1, "una vez")
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "high")
        self.assertIn("las ha repuesto", f["detail"])

    def test_put_back_only_if_they_are_back(self):
        """Tras reponer se vuelven a leer: si no quedaron, no se dice «repuestas» (y el aviso es crítico)."""
        seen = iter(["rw,nsdelegate", "rw", "rw", "rw"])

        def sc(nr, *args):
            if nr == cgroupfs.SYS_OPEN_TREE:
                raise OSError(1, "Operation not permitted")
            return {cgroupfs.SYS_FSOPEN: 40, cgroupfs.SYS_FSPICK: 43, cgroupfs.SYS_FSMOUNT: 41}.get(nr, 0)
        cgroupfs._restored.clear()
        self.addCleanup(cgroupfs._restored.clear)
        with mock.patch.object(cgroupfs, "cgroup2_mount", lambda paths=None: ("/sys/fs/cgroup",
                                                                              cgroupfs._cg2_opts(next(seen)))), \
                mock.patch.object(cgroupfs, "_syscall", sc), mock.patch.object(cgroupfs.os, "close", lambda fd: None):
            cgroupfs.detached_cgroup2()
        self.assertFalse(cgroupfs._restored[0]["restored"])
        self.assertEqual(selfprotect.findings([{"at": 0, "action": "self_cgroup_options", **cgroupfs._restored[0]}])[0]
                         ["sev"], "crit")

    def test_a_hybrid_tree_by_open_tree_of_unified_before_fsmount(self):
        """rev-cgvista3: en un árbol híbrido (tmpfs en /sys/fs/cgroup), open_tree de unified/ antes que fsmount."""
        tmpfs = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmpfs, True)
        real_ino = os.stat(self.d).st_ino
        asked = []

        def detached(path="/sys/fs/cgroup", fsmount_only=False, open_tree_only=False):
            asked.append((path, fsmount_only, open_tree_only))
            if fsmount_only:
                raise AssertionError("montó cgroup2")
            return os.open(self.d if path.endswith("unified") else tmpfs, os.O_RDONLY), "open_tree"
        with mock.patch.object(cgroupfs, "detached_cgroup2", detached), \
                mock.patch.object(cgroupfs, "fstype",
                                  lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC if os.fstat(fd).st_ino == real_ino else 0):
            r = cgroupfs.Root("/sys/fs/cgroup")
            self.addCleanup(r.close)
        self.assertEqual(asked, [("/sys/fs/cgroup", False, False), ("/sys/fs/cgroup/unified", False, True)])
        self.assertEqual(r.how, "open_tree")

    def test_a_covered_path_falls_back_to_fsmount(self):
        """Lo que open_tree clona de la ruta no es cgroup2 (algo montado encima de /sys/fs/cgroup): el respaldo, fsmount,
        da la raíz de verdad."""
        cover = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, cover, True)
        real_ino = os.stat(self.d).st_ino
        asked = []

        def detached(path="/sys/fs/cgroup", fsmount_only=False, open_tree_only=False):
            asked.append(fsmount_only)
            return os.open(self.d if fsmount_only else cover, os.O_RDONLY), "fsmount" if fsmount_only else "open_tree"
        with mock.patch.object(cgroupfs, "detached_cgroup2", detached), \
                mock.patch.object(cgroupfs, "fstype",
                                  lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC if os.fstat(fd).st_ino == real_ino else 0):
            r = cgroupfs.Root("/sys/fs/cgroup")
            self.addCleanup(r.close)
        self.assertEqual((asked, r.how), ([False, False, True], "fsmount"))   # la ruta, unified/ y fsmount
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")

    def test_no_cgroup2_no_mount(self):
        """cgroup v1 sin la jerarquía unificada: no se monta cgroup2 (lo haría visible a todos)."""
        def sc(nr, *args):
            if nr == cgroupfs.SYS_OPEN_TREE:
                raise OSError(1, "Operation not permitted")
            raise AssertionError("montó cgroup2")
        with self.mountinfo(None), mock.patch.object(cgroupfs, "_syscall", sc):
            with self.assertRaises(OSError):
                cgroupfs.detached_cgroup2()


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
            def __init__(self, path, magic=cgroupfs.CGROUP2_SUPER_MAGIC):
                opened.append(path)
                self.path, self.fd, self.how = path, 3, "open_tree"
        selfprotect._cgroot.update(root=None, why=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None})
        with mock.patch.object(cgroupfs, "Root", R):
            self.assertIs(selfprotect._cg_root(), selfprotect._cg_root())
        self.assertEqual(opened, [selfprotect.CGROUP_ROOT])

    def test_a_hybrid_tree_uses_its_unified_root(self):
        def root(path, magic=cgroupfs.CGROUP2_SUPER_MAGIC):
            if not path.endswith("unified"):
                raise cgroupfs.ViewError(18, "not cgroup2", path)
            return mock.Mock(path=path, fd=3, how="open_tree")
        selfprotect._cgroot.update(root=None, why=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None})
        with mock.patch.object(cgroupfs, "Root", root):
            self.assertTrue(selfprotect._cg_root().path.endswith("/unified"))


class TheRootIsOpenedAgain(unittest.TestCase):
    """rev-cgvista2 (2): sin montaje propio, se vuelve a intentar cada CGROOT_RETRY_S; con él, no."""

    def setUp(self):
        selfprotect._cgroot.update(root=None, why=None, kind=None, at=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None, "kind": None, "at": None})
        self.made = []

    def root(self, hows):
        it = iter(hows)

        def make(path, magic=cgroupfs.CGROUP2_SUPER_MAGIC):
            r = mock.Mock(path=path, fd=3, how=next(it))
            self.made.append(r)
            return r
        return mock.patch.object(cgroupfs, "Root", make)

    def test_until_it_has_its_own_mount(self):
        t = [100.0]
        with self.root(["path", "open_tree"]), mock.patch.object(selfprotect.time, "monotonic", lambda: t[0]):
            first = selfprotect._cg_root()
            self.assertEqual(first.how, "path")
            t[0] += selfprotect.CGROOT_RETRY_S - 1
            self.assertIs(selfprotect._cg_root(), first)          # aún no
            t[0] += 2
            second = selfprotect._cg_root()
        self.assertEqual(second.how, "open_tree")
        first.close.assert_not_called()            # retirada, no cerrada: otro hilo puede estar usándola
        self.assertIn(first, selfprotect._cgroot.get("retired") or [])

    def test_not_with_its_own_mount(self):
        t = [100.0]
        with self.root(["open_tree"]), mock.patch.object(selfprotect.time, "monotonic", lambda: t[0]):
            r = selfprotect._cg_root()
            t[0] += 10 * selfprotect.CGROOT_RETRY_S
            self.assertIs(selfprotect._cg_root(), r)
        self.assertEqual(len(self.made), 1)

    def test_where_it_does_not_apply(self):
        def none(path, magic=cgroupfs.CGROUP2_SUPER_MAGIC):
            raise cgroupfs.ViewError(18, "not cgroup2", path)
        with mock.patch.object(cgroupfs, "Root", none), mock.patch.object(selfprotect, "cg_kind", lambda: "v1"):
            self.assertIsNone(selfprotect._cg_root())
        self.assertEqual(selfprotect._cgroot["kind"], "v1")

    def test_the_kinds(self):
        real = os.stat

        def ns(ino):
            def stat(path, *a, **k):
                if path in ("/proc/self/ns/cgroup", "/proc/1/ns/cgroup"):   # pid 1, en el mismo
                    return os.stat_result((0, ino, 0, 0, 0, 0, 0, 0, 0, 0))
                return real(path, *a, **k)
            return mock.patch.object(selfprotect.os, "stat", stat)
        with ns(4026532111):
            self.assertEqual(selfprotect.cg_kind(), "ns")
        with ns(selfprotect.INIT_CGROUP_NS), mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: None), \
                mock.patch.object(selfprotect, "_cg2_ever", lambda path="/proc/self/cgroup": False):
            self.assertEqual(selfprotect.cg_kind(), "v1")
        with ns(selfprotect.INIT_CGROUP_NS), mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: None), \
                mock.patch.object(selfprotect, "_cg2_ever", lambda path="/proc/self/cgroup": True):
            self.assertIsNone(selfprotect.cg_kind(), "cgroup2 montado antes en este arranque y quitado: no es v1")
        with ns(selfprotect.INIT_CGROUP_NS), mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: ["nsdelegate"]):
            self.assertIsNone(selfprotect.cg_kind())

    def test_doctor_says_it_in_a_container(self):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "cg_kind", lambda: "ns"), \
                mock.patch.object(doctor, "_baseline_sealed", return_value=False), \
                mock.patch.object(doctor, "_run", lambda argv, *a, **k: (0, "yes\n")):
            got = doctor.check_host({"now": None, "cfg": {}})
        self.assertIn("en un espacio de cgroups", got["detail"])


class WhatIsWatchedForMounts(_Tree):
    def test_the_root_and_system_slice(self):
        """rev-cgvista v24: sobre qué no se monta: la raíz de cgroup2 y system.slice."""
        with mock.patch.object(selfprotect, "CGROUP", self.sl):
            got = selfprotect.cg_mount_points()
        self.assertEqual(got, {self.ino(): bpflsm.ROLE_SLICE_LIMITS, self.ino("system.slice"): bpflsm.ROLE_SLICE_LIMITS})

    def test_from_pid_1_and_arx(self):
        """rev-cgvista v25: desde dónde se mira: el espacio de montajes de pid 1 y los de Arx."""
        real = os.stat
        ns = {"/proc/1/ns/mnt": 4026531841, "/proc/500/ns/mnt": 4026532999, "/proc/600/ns/mnt": 4026531841,
              "/proc/700/ns/mnt": 4026533111}

        def stat(path, *a, **k):
            if isinstance(path, str) and path in ns:
                return os.stat_result((0, ns[path], 0, 0, 0, 0, 0, 0, 0, 0))
            return real(path, *a, **k)
        with mock.patch.object(selfprotect.os, "stat", stat):
            got = selfprotect.mount_namespaces({500: bpflsm.ROLE_GUARD, 600: bpflsm.ROLE_GATE,
                                                700: bpflsm.ROLE_CHILD})
        self.assertEqual(got, [4026531841, 4026532999])   # pid 1 primero; un hijo de Arx no cuenta


class AUnitIsSeenByItsOwnDirectory(_Tree):
    def test_not_by_one_inside(self):
        """rev-cgvista v27: una unidad está «vista» si se ve su directorio, no por uno de dentro."""
        os.makedirs(os.path.join(self.sl, "arx.service", "sub"))
        real_stat = cgroupfs.Root.stat

        def stat(self, rel):
            if rel.rstrip("/").endswith("system.slice/arx.service"):
                raise cgroupfs.ViewError(18, "a mount on the way", rel)
            return real_stat(self, rel)
        with mock.patch.object(cgroupfs.Root, "stat", stat):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "core": ()})
        self.assertEqual(selfprotect._cgfiles_view["units"], ("arx-gate.service",))


class NothingIsRemovedWithAViewThatCannotBeChecked(_Tree):
    def sg(self, cgfiles):
        calls = {"del": [], "upd": []}
        fake = mock.Mock(cgfiles=dict(cgfiles), files_fd=1, cgcore=set())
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

    def test_keep_does_not_trim_what_matters(self):
        """rev-cgvista N1: con más de MAX_SELF, lo de cada unidad (lo de antes, con keep, también) va primero; de lo
        demás, lo de ahora y lo más reciente de antes."""
        n = bpflsm.MAX_SELF
        for fake, calls in self.sg({}):
            bpflsm.SelfGuard.protect_files(fake, {1: 1, 2: 1, **{100 + i: 1 for i in range(10)}}, core={1, 2})
            self.assertEqual(fake.cgcore, {1, 2})
            # la unidad tapada (1 y 2 ya no se ven) y sus cgroups de dentro que se recrean sin parar
            bpflsm.SelfGuard.protect_files(fake, {10_000 + i: 1 for i in range(n)}, keep=True, core=set())
            self.assertIn(1, fake.cgfiles)
            self.assertIn(2, fake.cgfiles)
            self.assertEqual(len(fake.cgfiles), n)
            self.assertEqual(fake.cgcore, {1, 2})
        for fake, calls in self.sg({}):   # sin keep, también: lo de la unidad antes que lo de dentro
            bpflsm.SelfGuard.protect_files(fake, {**{10_000 + i: 1 for i in range(n)}, 1: 1}, core={1})
            self.assertIn(1, fake.cgfiles)
            self.assertEqual(len(fake.cgfiles), n)

    def test_what_matters_is_said_by_the_view(self):
        os.makedirs(os.path.join(self.sl, "arx.service", "sub"))
        open(os.path.join(self.sl, "arx.service", "sub", "cgroup.kill"), "w").close()
        for name in ("cgroup.kill", "cgroup.freeze"):
            open(os.path.join(self.sl, name), "w").close()
        selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "core": ()})
        core = set(selfprotect._cgfiles_view["core"])
        for parts in (("system.slice", "arx.service"), ("system.slice", "arx.service", "cgroup.kill"),
                      ("system.slice", "cgroup.kill")):
            self.assertIn(self.ino(*parts), core, parts)
        self.assertNotIn(self.ino("system.slice", "arx.service", "sub"), core)
        self.assertNotIn(self.ino("system.slice", "arx.service", "sub", "cgroup.kill"), core)

    def test_the_gate_passes_what_matters(self):
        k = selfprotect.Keeper({})
        got = []
        k.sg = mock.Mock(mounts_guarded=[], protect_files=lambda files, keep=False, core=(): got.append(set(core)))
        selfprotect._cgfiles_view.update(core=(7,))
        self.addCleanup(selfprotect._cgfiles_view.update, {"core": ()})
        with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {7: 1}), \
                mock.patch.object(selfprotect, "cgfiles_complete", lambda: True):
            k._sync_cgfiles({})
        self.assertEqual(got, [{7}])

    def test_the_mounts_are_said_to_the_kernel(self):
        """rev-cgvista v26: con el programa de montaje cargado, cada repaso le dice sobre qué y desde dónde."""
        k = selfprotect.Keeper({})
        said = []
        k.sg = mock.Mock(mounts_guarded=["mount"], protect_files=lambda files, keep=False, core=(): None,
                         protect_mounts=lambda inodes, ns: said.append((dict(inodes), list(ns))))
        with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {}), \
                mock.patch.object(selfprotect, "cgfiles_complete", lambda: True), \
                mock.patch.object(selfprotect, "cg_mount_points", lambda: {5: 2}), \
                mock.patch.object(selfprotect, "mount_namespaces", lambda procs: [41]):
            k._sync_cgfiles({})
        self.assertEqual(said, [({5: 2}, [41])])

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
        k.sg = mock.Mock(mounts_guarded=[], protect_files=lambda files, keep=False, core=(): calls.append(keep))
        for complete in (True, False):
            with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {1: 1}), \
                    mock.patch.object(selfprotect, "cgfiles_complete", lambda c=complete: c):
                k._sync_cgfiles({})
        self.assertEqual(calls, [False, True])

    def blind(self, view, active, rounds=1):
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update({"members": {}, "how": None, "kind": None, **view})
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "why": None,
                                                           "members": {}, "how": None, "kind": None})
        with mock.patch.object(selfprotect, "_systemd_show",
                               lambda unit, props: {"ActiveState": "active" if unit in active else "inactive"}):
            for i in range(rounds):
                k._cgview_event(True, now=100.0 + i)
        return [e for e in k.events if e["action"] == "self_cgroup_blind"]

    def test_no_critical_where_it_does_not_apply(self):
        """rev-cgvista2 (3): cgroup v1 sin la jerarquía unificada, o dentro de un espacio de cgroups (un contenedor)."""
        both = ("arx.service", "arx-gate.service")
        for kind in ("v1", "ns"):
            self.assertEqual(self.blind({"units": (), "verified": False, "real": True, "why": "x", "kind": kind},
                                        both, rounds=3), [], kind)
        self.assertEqual(len(self.blind({"units": (), "verified": False, "real": True, "why": "x"}, both)), 1)

    def test_a_gate_that_starts_unable_to_check_its_view(self):
        """rev-cgvista2 (2): sin montaje propio, openat2 ni mnt_id: crítico en el primer repaso, una vez."""
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update(units=("arx.service", "arx-gate.service"), verified=False, real=True,
                                         why=None, how="path", members={}, kind=None)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "how": None})
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            for _ in range(3):
                k._cgview_blind()
        ev = [e for e in k.events if e["action"] == "self_cgroup_unverified"]
        self.assertEqual(len(ev), 1)
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("sin poder comprobar", f["detail"])
        k2 = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update(how="open_tree")
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            k2._cgview_blind()
        self.assertEqual([e for e in k2.events if e["action"] == "self_cgroup_unverified"], [])

    def test_a_unit_directory_its_process_is_not_in(self):
        """rev-cgvista2 (2): el cgroup que se ve como el de la unidad tiene que tener dentro su proceso principal (el
        núcleo escribe cgroup.procs: otro cgroup montado encima no lo trae)."""
        both = ("arx.service", "arx-gate.service")
        me = os.getpid()
        show = {"arx.service": {"ActiveState": "active", "MainPID": "500"},
                "arx-gate.service": {"ActiveState": "active", "MainPID": str(me)}}

        def blind(members, rounds=1):
            k = selfprotect.Keeper({})
            selfprotect._cgfiles_view.update(units=both, verified=True, real=True, why=None, how="open_tree",
                                             members=members, kind=None)
            self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "members": {}, "real": False})
            with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: show.get(unit, {})), \
                    mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: int(show[unit]["MainPID"])):
                for _ in range(rounds):
                    k._cgview_blind()
            return [e["missing"] for e in k.events if e["action"] == "self_cgroup_blind"]
        self.assertEqual(blind({"arx-gate.service": (me,), "arx.service": (500,)}), [])
        self.assertEqual(blind({"arx-gate.service": (4242,), "arx.service": (500,)}), [["arx-gate.service"]])
        self.assertEqual(blind({"arx-gate.service": (me,), "arx.service": (600,)}, rounds=1), [])
        self.assertEqual(blind({"arx-gate.service": (me,), "arx.service": (600,)}, rounds=2), [["arx.service"]])

    def test_without_its_own_cgroup_critical_at_once(self):
        """rev-cgvista C3: el gate sin su propio cgroup (o sin la raíz de cgroup2), en crítico y en el primer repaso."""
        both = ("arx.service", "arx-gate.service")
        ev = self.blind({"units": ("arx.service",), "verified": True, "real": True, "why": None}, both)
        self.assertEqual([e["missing"] for e in ev], [["arx-gate.service"]])
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("no ve el cgroup de arx-gate.service", f["detail"])
        ev = self.blind({"units": (), "verified": False, "real": True, "why": "/sys/fs/cgroup: not cgroup2"}, both)
        self.assertEqual(ev[0]["missing"], ["arx-gate.service", "cgroup2"])

    def test_without_the_guardians_in_two_views_in_a_row(self):
        both = ("arx.service", "arx-gate.service")
        view = {"units": ("arx-gate.service",), "verified": True, "real": True, "why": None}
        self.assertEqual(self.blind(view, both, rounds=1), [])               # un reinicio del guardián
        self.assertEqual([e["missing"] for e in self.blind(view, both, rounds=3)], [["arx.service"]])   # una vez
        self.assertEqual(self.blind(view, ("arx-gate.service",), rounds=3), [])   # el guardián parado: no falta

    def test_a_test_tree_is_never_blind(self):
        self.assertEqual(self.blind({"units": (), "verified": False, "real": False, "why": "x"},
                                    ("arx.service", "arx-gate.service"), rounds=3), [])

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
       "i_ino": 64, "p_mnt": 0, "mnt_flags": 16}
MAPS = {"protect": 3, "state": 4, "tries": 5, "files": 6, "mnts": 7, "mntns": 8}
KEYS = {"protect": 4, "state": 4, "tries": 4, "files": 8, "mnts": 8, "mntns": 4}
UNIT_DIR, ROOT_DIR, OTHER, HOST_NS, UNIT_NS = 7001, 7100, 9999, 4026531841, 4026532999
GUARD, ROOT = 500, 4242


class TheMountProgram(unittest.TestCase):
    def kernel(self, pid, ino=UNIT_DIR, magic=bpflsm.CGROUP2_MAGIC, ns=HOST_NS, arg=1, nsproxy=True, flags=None,
               ro=False):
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
        mnt = 0x5000
        vm.put(path + OFF["p_mnt"], 8, mnt)
        vm.put(mnt + OFF["mnt_flags"], 4, bpflsm.MNT_READONLY if ro else 0)
        if flags is not None:
            vm.put(ctx + 8 * 3, 8, flags)
        code = bpflsm.mount_program(OFF, *(MAPS[k] for k in ("protect", "state", "tries", "files", "mnts", "mntns")),
                                    arg, 3 if flags is not None else None)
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

    def test_what_puts_nothing_on_top_goes_through(self):
        """rev-cgvista2 (4): un cambio de propagación y, desde el espacio de montajes de una unidad que se prepara, un
        remontaje de las banderas de un montaje (lo que hace systemd al poner de solo lectura lo que cuelga de /sys)."""
        B = bpflsm
        self.assertEqual(self.kernel(ROOT, flags=1 << 18)[0], "allow")                       # MS_PRIVATE
        self.assertEqual(self.kernel(ROOT, flags=(1 << 20) | (1 << 14))[0], "allow")         # MS_SHARED|MS_REC
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, flags=1 << 18)[0], "allow")
        for ns in (UNIT_NS,):
            self.assertEqual(self.kernel(ROOT, ns=ns, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY, ro=True)[0], "allow")
            self.assertEqual(self.kernel(ROOT, ns=ns, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0], "allow")
            self.assertEqual(self.kernel(ROOT, ns=ns, flags=B.MS_REMOUNT | B.MS_BIND)[0], "allow")       # sigue rw
            self.assertEqual(self.kernel(ROOT, ns=ns, ino=ROOT_DIR, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0],
                             "allow")

    def test_a_remount_in_the_space_of_pid_1_or_of_arx(self):
        """rev-cgvista3 (3a): en el espacio de montajes de pid 1 (o en los de Arx), un remontaje de las banderas va a
        las reglas de siempre: poner de solo lectura /sys/fs/cgroup deja a systemd sin cgroups."""
        B = bpflsm
        for flags in (B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY, B.MS_REMOUNT | B.MS_BIND):
            self.assertEqual(self.kernel(ROOT, ns=HOST_NS, flags=flags)[0], "deny", flags)
            self.assertEqual(self.kernel(ROOT, ns=HOST_NS, ino=ROOT_DIR, flags=flags)[0], "deny", flags)
        self.assertEqual(self.kernel(1, ns=HOST_NS, ino=ROOT_DIR, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0],
                         "allow")                                                            # pid 1, como siempre
        self.assertEqual(self.kernel(GUARD, ns=HOST_NS, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0], "allow")

    def test_what_still_does_not(self):
        B = bpflsm
        self.assertEqual(self.kernel(ROOT, ns=UNIT_NS, flags=B.MS_REMOUNT | B.MS_BIND, ro=True)[0], "deny")   # quitar ro
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, flags=B.MS_REMOUNT)[0], "deny")   # las opciones de cgroup2
        self.assertEqual(self.kernel(ROOT, flags=B.MS_BIND)[0], "deny")
        self.assertEqual(self.kernel(ROOT, flags=B.MS_BIND | (1 << 18))[0], "deny")         # bind (y propagación)
        self.assertEqual(self.kernel(ROOT, flags=0)[0], "deny")                            # uno nuevo
        self.assertEqual(self.kernel(ROOT, flags=0x2000)[0], "deny")                       # MS_MOVE
        self.assertEqual(self.kernel(1, ino=ROOT_DIR, flags=B.MS_REMOUNT)[0], "allow")     # pid 1, como siempre

    def test_both_hooks_by_the_position_of_the_target(self):
        for arg in (0, 1):
            self.assertEqual(self.kernel(ROOT, arg=arg)[0], "deny", arg)

    def test_what_is_allowed(self):
        self.assertEqual(self.kernel(GUARD)[0], "allow")                     # Arx
        self.assertEqual(self.kernel(1, ino=ROOT_DIR)[0], "allow")           # pid 1, con el rol que puede tocar
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, ns=UNIT_NS)[0], "allow")   # una unidad que se prepara
        self.assertEqual(self.kernel(ROOT, ns=UNIT_NS)[0], "deny")           # lo de una unidad de Arx: desde ninguno
        self.assertEqual(self.kernel(ROOT, ino=OTHER)[0], "allow")
        self.assertEqual(self.kernel(ROOT, magic=0xEF53)[0], "allow")
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, nsproxy=False)[0], "allow")   # una tarea que sale
        self.assertEqual(self.kernel(ROOT, nsproxy=False)[0], "deny")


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
        self.assertFalse(g.remount_guarded)

    def test_the_remount_of_the_superblock(self):
        """rev-cgvista3 (3b): con sb_remount, su programa, con el s_dev del cgroup2 del sistema."""
        devs = []
        real = bpflsm.remount_program

        def prog(off, p, s, t, arg, dev=None):
            devs.append((arg, dev))
            return real(off, p, s, t, arg, dev)
        with mock.patch.object(cgroupfs, "cgroup2_dev", lambda paths=None: 27), \
                mock.patch.object(bpflsm, "remount_program", prog):
            g, loaded = self.guard({**self.BASE, "mount": None, "mount_arg": None, "move_mount": None,
                                    "move_mount_arg": None, "sb_remount": 13, "sb_remount_arg": 0})
        self.assertIn((b"arx_self_remnt", 13), loaded)
        self.assertTrue(g.remount_guarded)
        self.assertEqual(devs, [(0, 27)])
        g, loaded = self.guard({**self.BASE, "sb_remount": 13, "sb_remount_arg": None})
        self.assertFalse(g.remount_guarded)
        self.assertNotIn(b"arx_self_remnt", [n for n, _h in loaded])

    def test_the_rest_goes_on_if_the_kernel_says_no(self):
        def load(code, hook, name):
            if name == b"arx_self_remnt":
                raise bpflsm.BpfError("EINVAL")
            return 200, ""
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "self_offsets", lambda btf: {**self.BASE, "sb_remount": 13,
                                                                        "sb_remount_arg": 0}), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 100), \
                mock.patch.object(bpflsm, "prog_load", load), mock.patch.object(bpflsm, "attach", lambda fd: 300), \
                mock.patch.object(cgroupfs, "cgroup2_dev", lambda paths=None: None):
            g = bpflsm.SelfGuard(f.name)
        self.assertFalse(g.remount_guarded)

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
    def btf(self, mount_params, move_params, remount_params=None):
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
        hooks = [("bpf_lsm_sb_mount", mount_params), ("bpf_lsm_move_mount", move_params)]
        if remount_params is not None:
            hooks.append(("bpf_lsm_sb_remount", remount_params))
        for hook, params in hooks:
            proto = b.add("", 13, len(params), 0, b"".join(struct.pack("<II", b.s(p), ptr) for p in params))
            b.add(hook, 12, 0, proto)
        return bpflsm.BTF(b.blob())

    def test_from_the_names_of_the_btf(self):
        off = bpflsm.self_offsets(self.btf(["dev_name", "path", "type", "flags", "data"], ["from_path", "to_path"]))
        self.assertEqual((off["mount_arg"], off["move_mount_arg"]), (1, 1))
        self.assertEqual((off["mount_flags_arg"], off["move_mount_flags_arg"]), (3, None))
        self.assertEqual((off["p_dentry"], off["nsproxy"], off["mnt_ns"], off["mntns_inum"]), (8, 1500, 24, 16))
        off = bpflsm.self_offsets(self.btf(["path", "dev_name"], ["to_path", "from_path"]))
        self.assertEqual((off["mount_arg"], off["move_mount_arg"]), (0, 0))
        self.assertIsNone(off["sb_remount"])

    def test_the_remount_of_the_superblock(self):
        """rev-cgvista3 (3b): sb_remount(sb, mnt_opts), por el nombre de su BTF; sin él, nada."""
        off = bpflsm.self_offsets(self.btf(["dev_name", "path"], ["from_path", "to_path"], ["sb", "mnt_opts"]))
        self.assertIsNotNone(off["sb_remount"])
        self.assertEqual(off["sb_remount_arg"], 0)
        off = bpflsm.self_offsets(self.btf(["dev_name", "path"], ["from_path", "to_path"], ["mnt_opts", "sb"]))
        self.assertEqual(off["sb_remount_arg"], 1)
        off = bpflsm.self_offsets(self.btf(["dev_name", "path"], ["from_path", "to_path"], ["x"]))
        self.assertIsNone(off["sb_remount_arg"])


if __name__ == "__main__":
    unittest.main()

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

        def detached():
            mounted.append(1)
            return os.open(self.d, os.O_RDONLY), "fsmount"
        with mock.patch.object(cgroupfs, "detached_cgroup2", detached), \
                mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            r = cgroupfs.Root("/sys/fs/cgroup")
            self.addCleanup(r.close)
        self.assertEqual((mounted, r.how, r.detached, r.checkable()), ([1], "fsmount", True, True))
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")   # desde el montaje, no la ruta

    def test_without_it_by_its_path(self):
        def refused():
            raise OSError(1, "fsmount: Operation not permitted; open_tree: Operation not permitted")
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
        with mock.patch.object(cgroupfs, "detached_cgroup2", lambda: (os.open(self.d, os.O_RDONLY), "fsmount")), \
                mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            with self.assertRaises(cgroupfs.ViewError):
                cgroupfs.Root("/sys/fs/cgroup")

    def test_the_calls_it_makes(self):
        calls = []

        def sc(nr, *args):
            calls.append(nr)
            if nr == cgroupfs.SYS_FSOPEN:
                return 40
            if nr == cgroupfs.SYS_FSMOUNT:
                self.assertEqual(args[2].value & 0x0F, 0x0F, "de solo lectura, nosuid, nodev, noexec")
                return 41
            return 0
        with mock.patch.object(cgroupfs, "_syscall", sc), mock.patch.object(cgroupfs.os, "close", lambda fd: None):
            self.assertEqual(cgroupfs.detached_cgroup2(), (41, "fsmount"))
        self.assertEqual(calls, [cgroupfs.SYS_FSOPEN, cgroupfs.SYS_FSCONFIG, cgroupfs.SYS_FSMOUNT])

        def no_fsopen(nr, *args):
            if nr == cgroupfs.SYS_FSOPEN:
                raise OSError(38, "Function not implemented")
            self.assertEqual(nr, cgroupfs.SYS_OPEN_TREE)
            self.assertEqual(args[1].value, b"/sys/fs/cgroup")
            self.assertEqual(args[2].value & 0x8001, 0x0001, "OPEN_TREE_CLONE sin AT_RECURSIVE")
            return 42
        with mock.patch.object(cgroupfs, "_syscall", no_fsopen):
            self.assertEqual(cgroupfs.detached_cgroup2(), (42, "open_tree"))


class WhatTheGateProtects(_Tree):
    def test_the_same_inodes_as_before(self):
        got = selfprotect._arx_cgfiles(self.sl)
        self.assertEqual(got[self.ino("system.slice", "arx.service")], bpflsm.ROLE_GUARD)
        self.assertEqual(got[self.ino("system.slice", "arx.service", "cgroup.kill")], bpflsm.ROLE_GUARD)
        self.assertEqual(got[self.ino("system.slice", "arx.service", "memory.max")], bpflsm.ROLE_GATE)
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
                self.path, self.fd = path, 3
        selfprotect._cgroot.update(root=None, why=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None})
        with mock.patch.object(cgroupfs, "Root", R):
            self.assertIs(selfprotect._cg_root(), selfprotect._cg_root())
        self.assertEqual(opened, [selfprotect.CGROUP_ROOT])

    def test_a_hybrid_tree_uses_its_unified_root(self):
        def root(path, magic=cgroupfs.CGROUP2_SUPER_MAGIC):
            if not path.endswith("unified"):
                raise cgroupfs.ViewError(18, "not cgroup2", path)
            return mock.Mock(path=path, fd=3)
        selfprotect._cgroot.update(root=None, why=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None})
        with mock.patch.object(cgroupfs, "Root", root):
            self.assertTrue(selfprotect._cg_root().path.endswith("/unified"))


class WhatIsWatchedForMounts(_Tree):
    def test_the_root_and_system_slice(self):
        """rev-cgvista v24: sobre qué no se monta: la raíz de cgroup2 y system.slice."""
        with mock.patch.object(selfprotect, "CGROUP", self.sl):
            got = selfprotect.cg_mount_points()
        self.assertEqual(got, {self.ino(): bpflsm.ROLE_GATE, self.ino("system.slice"): bpflsm.ROLE_GATE})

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
        selfprotect._cgfiles_view.update(view)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "why": None})
        with mock.patch.object(selfprotect, "_systemd_show",
                               lambda unit, props: {"ActiveState": "active" if unit in active else "inactive"}):
            for i in range(rounds):
                k._cgview_event(True, now=100.0 + i)
        return [e for e in k.events if e["action"] == "self_cgroup_blind"]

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
       "i_ino": 64}
MAPS = {"protect": 3, "state": 4, "tries": 5, "files": 6, "mnts": 7, "mntns": 8}
KEYS = {"protect": 4, "state": 4, "tries": 4, "files": 8, "mnts": 8, "mntns": 4}
UNIT_DIR, ROOT_DIR, OTHER, HOST_NS, UNIT_NS = 7001, 7100, 9999, 4026531841, 4026532999
GUARD, ROOT = 500, 4242


class TheMountProgram(unittest.TestCase):
    def kernel(self, pid, ino=UNIT_DIR, magic=bpflsm.CGROUP2_MAGIC, ns=HOST_NS, arg=1, nsproxy=True):
        tables = {"protect": {struct.pack("<I", GUARD): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "files": {struct.pack("<Q", UNIT_DIR): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "mnts": {struct.pack("<Q", ROOT_DIR): struct.pack("<I", bpflsm.ROLE_GATE)},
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
        self.assertIn(struct.pack("<I", ROOT), self.kernel(ROOT)[1].get("tries", {}))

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

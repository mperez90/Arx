"""0.1.2 · cgvista5: lo que decide algo sobre un proceso lee el árbol de cgroups de su copia, no de su ruta.

La copia: la de escritura del guardián o la raíz abierta (cgroup2, la raíz del árbol y la de PID 1); dentro de un
contenedor, la de su espacio para lo que no va al núcleo; la jerarquía v1 «systemd», la suya. Aquí la copia es un árbol
en un directorio temporal y /sys/fs/cgroup, «la ruta tapada»: lo que devuelve cada módulo tiene que salir del árbol
temporal, nunca de la ruta.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cgroupfs  # noqa: E402
from arx.modules import selfprotect  # noqa: E402

REAL = "/sys/fs/cgroup"


class _Copy(unittest.TestCase):
    """Un árbol de cgroups en un directorio temporal como copia del de verdad."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        open(os.path.join(self.d, "cgroup.controllers"), "w").close()
        self.root = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(self.root.close)
        for p in (mock.patch.object(selfprotect, "_cg_root", lambda: self.root),
                  mock.patch.object(cgroupfs, "writable_tree", lambda: None)):
            p.start()
            self.addCleanup(p.stop)

    def put(self, rel, text=""):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def mkdir(self, rel):
        os.makedirs(os.path.join(self.d, rel), exist_ok=True)
        return os.stat(os.path.join(self.d, rel)).st_ino


class ContainersFromTheCopy(_Copy):
    def test_delegated_is_what_the_copy_says(self):
        from arx.modules import containers
        self.mkdir("system.slice/docker-x.scope")
        real = os.stat(os.path.join(self.d, "system.slice/docker-x.scope"))
        stat = self.root.stat
        for uid, want in ((1000, True), (0, False)):
            fake = os.stat_result((real.st_mode, real.st_ino, real.st_dev, 1, uid, uid, 0, 0, 0, 0))
            with mock.patch.object(self.root, "stat", lambda rel, f=fake: f if rel == "system.slice/docker-x.scope"
                                   else stat(rel)):
                self.assertEqual(containers.delegated({"cgroup": "system.slice/docker-x.scope"}), want, uid)


class ProfileFromTheCopy(_Copy):
    def test_the_running_services(self):
        from arx.modules import profile
        for rel in ("system.slice/a.service", "system.slice/b.service", "system.slice/c.slice"):
            self.mkdir(rel)
        self.put("system.slice/nota.service")      # un fichero con ese nombre no es un servicio
        self.assertEqual(profile.running_services(), ["system.slice/a.service", "system.slice/b.service"])
        self.assertTrue(profile._cgroup_exists("system.slice/a.service"))
        self.assertEqual(profile._cgroup_id("system.slice/a.service"),
                         str(os.stat(os.path.join(self.d, "system.slice/a.service")).st_ino))
        ids = profile._live_cgroups(fresh=True)
        self.assertEqual(ids[os.stat(os.path.join(self.d, "system.slice/b.service")).st_ino], "system.slice/b.service")

    def test_a_package_transaction_is_what_the_copy_says(self):
        from arx.modules import procring, profile
        self.put("system.slice/run-r1.service/cgroup.procs", "4242\n")
        with mock.patch.object(procring, "package_manager", lambda p: p == 4242):
            self.assertTrue(profile._package_transaction(None, "system.slice/run-r1.service"))
            self.assertEqual(profile._cgroup_pids("system.slice/run-r1.service"), [4242])


class RootcheckFromTheCopy(_Copy):
    def test_the_pids_of_every_cgroup(self):
        from arx.modules import rootcheck
        self.put("cgroup.procs", "1\n")
        self.put("system.slice/x.service/cgroup.procs", "77\n78\n")
        self.put("user.slice/user-1000.slice/session-1.scope/cgroup.procs", "900\n")
        self.assertEqual(rootcheck.cgroup_pids(REAL), {1, 77, 78, 900})

    def test_without_the_copy_it_is_said(self):
        from arx.modules import rootcheck
        with mock.patch.object(selfprotect, "_cg_root", lambda: None), \
                mock.patch.object(selfprotect, "_cg_other_root", lambda kind: None):
            self.assertIsNone(rootcheck.cgroup_pids(REAL))
            got = rootcheck.check_processes(listing=lambda: ["1"], raw=lambda: ["1"])
        self.assertEqual([f["kind"] for f in got], ["rootkit_cgroups_unseen"])
        self.assertIn("el árbol de cgroups no se pudo abrir", got[0]["detail"])


class MaintenanceFromTheCopy(_Copy):
    def scope(self, procs):
        from arx.modules import maintenance
        self.put(f"{maintenance.SLICE}/m1.scope/cgroup.procs", procs)
        self.put(f"{maintenance.SLICE}/m1.scope/cgroup.kill", "")
        return maintenance.MaintenanceProcess(mock.Mock(), ["dpkg"], scope="m1.scope")

    def test_what_is_left_is_killed_through_the_copy(self):
        from arx.modules import maintenance
        p = self.scope("123\n")
        p._reap()
        with open(os.path.join(self.d, maintenance.SLICE, "m1.scope", "cgroup.kill")) as f:
            self.assertEqual(f.read(), "1")
        self.assertTrue(p._scope_stopped)

    def test_an_empty_scope_is_left_alone(self):
        from arx.modules import maintenance
        p = self.scope("")
        p._reap()
        with open(os.path.join(self.d, maintenance.SLICE, "m1.scope", "cgroup.kill")) as f:
            self.assertEqual(f.read(), "")

    def test_without_the_copy_the_scope_is_stopped_whole_and_it_is_said(self):
        from arx.modules import maintenance, vitals
        p = self.scope("123\n")
        said = []
        with mock.patch.object(selfprotect, "_cg_root", lambda: None), \
                mock.patch.object(selfprotect, "_cg_other_root", lambda kind: None), \
                mock.patch.object(vitals, "report", said.append), \
                mock.patch.object(maintenance.runcmd, "run", return_value=mock.Mock(returncode=0)) as run:
            p._reap()
        self.assertEqual(run.call_args[0][0][:2], ["systemctl", "stop"])
        self.assertEqual(len(said), 1)
        self.assertIn("m1.scope", said[0]["detail"])


class SensorsAndPressureFromTheCopy(_Copy):
    def test_the_cpu_of_a_cgroup(self):
        from arx.modules import sensors
        self.put("system.slice/x.service/cpu.stat", "usage_usec 1000000\nuser_usec 1\n")
        sensors._cg_cpu.pop("system.slice/x.service", None)
        self.assertIsNone(sensors._cgroup_rate("system.slice/x.service", 10.0, {}))
        self.put("system.slice/x.service/cpu.stat", "usage_usec 3000000\nuser_usec 1\n")
        self.assertAlmostEqual(sensors._cgroup_rate("system.slice/x.service", 11.0, {}), 2.0)

    def test_the_leaves_and_what_they_use(self):
        from arx.modules import pressure
        self.put("system.slice/x.service/cpu.stat", "usage_usec 5\n")
        self.put("system.slice/x.service/memory.current", "4096\n")
        self.put("system.slice/x.service/memory.stat", "anon 1\nfile 1024\nshmem 0\nslab_reclaimable 0\n")
        self.mkdir("user.slice/user-1000.slice")
        self.assertEqual(sorted(pressure._leaves()), ["system.slice/x.service", "user.slice/user-1000.slice"])
        self.assertEqual(pressure._read_stat("system.slice/x.service", "cpu"), 5)
        self.assertEqual(pressure._unreclaimable("system.slice/x.service"), 3072)


class ConfinementFromTheCopy(_Copy):
    def test_the_ssh_templates(self):
        from arx.modules.response import confinement
        self.mkdir("system.slice/system-sshd.slice")
        with mock.patch.object(confinement, "_UNIT_DIRS", ()):
            self.assertEqual(confinement._ssh_templates(), ["sshd"])

    def test_a_confinement_comes_back_for_a_cgroup_of_the_copy(self):
        from arx.modules.response import blocking, confinement
        self.mkdir("system.slice/x.service")
        block = {"revert": {"tool": "confine", "units": [{"path": "system.slice/x.service",
                                                          "set": confinement._CONFINE_SETS[2]}]}}
        with mock.patch.object(blocking, "_load_blocks", lambda: [block]), \
                mock.patch.object(confinement.runcmd, "run", return_value=mock.Mock(returncode=0)) as run:
            report = {}
            confinement._restore_confinements(report)
        asked = [c[0][0] for c in run.call_args_list if c[0][0][:3] == ["nft", "get", "element"]]
        self.assertEqual(len(asked), 1, "el cgroup está en la copia: se mira su confinamiento")
        self.assertEqual(report["failed"], 0)

    def test_without_the_copy_it_is_not_taken_as_stopped(self):
        from arx.modules.response import blocking, confinement
        block = {"revert": {"tool": "confine", "units": [{"path": "system.slice/x.service",
                                                          "set": confinement._CONFINE_SETS[2]}]}}
        with mock.patch.object(selfprotect, "_cg_root", lambda: None), \
                mock.patch.object(selfprotect, "_cg_other_root", lambda kind: None), \
                mock.patch.object(blocking, "_load_blocks", lambda: [block]), \
                mock.patch.object(confinement.runcmd, "run", return_value=mock.Mock(returncode=0)):
            report = {}
            confinement._restore_confinements(report)
        self.assertEqual(report["failed"], 1)


class WhoAdministersFromTheCopy(_Copy):
    """rev-cgvista2-l5 D1: el id de user-UID.slice que va al núcleo y el cgroup donde se engancha ownmark."""

    def test_the_slices_of_the_sessions(self):
        from arx.modules import kguard
        ino = self.mkdir("user.slice/user-1000.slice")
        self.put("user.slice/user-1001.slice")       # un fichero no es una sesión
        self.assertEqual(kguard.Accounts(cgroup_root=REAL).slices(), {1000: ino})

    def test_ownmark_takes_the_cgroup_of_the_copy(self):
        from arx.modules import ownmark
        ino = self.mkdir("arx.slice/arx.service")
        seen = []
        with mock.patch.object(ownmark, "_open_link", lambda i, inode: seen.append(inode) or [9]), \
                mock.patch.object(ownmark.b, "close_fds", lambda *a, **k: None):
            self.assertTrue(ownmark.LinkHold().take([5], f"{REAL}/arx.slice/arx.service", {5}))
        self.assertEqual(seen, [ino])
        fd = ownmark._open_cgroup(f"{REAL}/arx.slice/arx.service")
        self.addCleanup(os.close, fd)
        self.assertEqual(os.fstat(fd).st_ino, ino)


class InsideAContainer(_Copy):
    """rev-cgvista2-l5 D2: en un contenedor (cg_kind «ns») lo que no va al núcleo usa la raíz de su espacio."""

    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(selfprotect, "_cg_root", lambda: None),
                  mock.patch.object(selfprotect, "_cg_other_root", lambda kind: self.root if kind == "ns" else None)):
            p.start()
            self.addCleanup(p.stop)

    def test_the_own_limits_and_the_sessions(self):
        self.put("arx.slice/arx-gate.service/memory.max", "268435456\n")
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx-gate.service"):
            self.assertEqual(selfprotect._own_limit("memory.max"), 268435456)
        self.mkdir("user.slice/user-1000.slice")
        with selfprotect._cg_view(f"{REAL}/user.slice", ns=True) as (r, base, _real):
            self.assertEqual([n for n, _d in r.listdir(base)], ["user-1000.slice"])

    def test_what_goes_to_the_kernel_has_no_root(self):
        self.mkdir("user.slice/user-1000.slice")
        with self.assertRaises(selfprotect.NoTree):
            selfprotect._cg_stat(f"{REAL}/user.slice/user-1000.slice", ns=False)
        from arx.modules import bpflsm
        self.assertIsNone(bpflsm.cgroup_id("user.slice/user-1000.slice"))
        with selfprotect._cg_view(f"{REAL}/arx.slice") as (r, _base, _real):
            self.assertIsNone(r, "_arx_cgfiles y lo que se protege: sin raíz, como hasta ahora")

    def test_the_root_of_a_namespace(self):
        open(os.path.join(self.d, "cgroup.events"), "w").close()    # no es la raíz del árbol, es la de un espacio
        with mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            with self.assertRaises(cgroupfs.ViewError):
                cgroupfs.Root(self.d, host_root="")
            cgroupfs.Root(self.d, host_root="", nsroot=True).close()
        with self.assertRaises(cgroupfs.ViewError):
            cgroupfs.Root(self.d, nsroot=True)                    # cgroup2 sigue haciendo falta


class OnCgroupV1(_Copy):
    def test_a_unit_with_processes_in_the_systemd_hierarchy(self):
        v1 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, v1, True)
        os.makedirs(os.path.join(v1, "system.slice", "arx.service"))
        with open(os.path.join(v1, "system.slice", "arx.service", "cgroup.procs"), "w") as f:
            f.write("500\n")
        r = cgroupfs.Root(v1, magic=None)
        self.addCleanup(r.close)
        with mock.patch.object(selfprotect, "_cg_root", lambda: None), \
                mock.patch.object(selfprotect, "_cg_other_root", lambda kind: r if kind == "v1" else None):
            self.assertTrue(selfprotect._unit_procs("arx.service"))
            os.remove(os.path.join(v1, "system.slice", "arx.service", "cgroup.procs"))
            self.assertFalse(selfprotect._unit_procs("arx.service"))


class TheSystemsMountOnly(unittest.TestCase):
    """rev-cgvista2-l5 D3: en el espacio de PID 1 solo cuenta el cgroup2 del sistema; las opciones, solo en el
    anfitrión."""

    def setUp(self):
        selfprotect._cgmounts.clear()
        self.addCleanup(selfprotect._cgmounts.clear)

    def watch(self, views):
        out, made = [], []
        it = iter(views)
        cur = [None]
        with mock.patch.object(cgroupfs, "cgroup2_mounts", lambda info: dict(cur[0])), \
                mock.patch.object(cgroupfs, "make_writable", lambda *a, **k: made.append(a)), \
                mock.patch.object(selfprotect, "_host_pid1", lambda: True):
            for i, v in enumerate(it):
                cur[0] = v
                out += selfprotect.cg_mounts_watch("pid1", 1, now=100.0 + i * (selfprotect.CG_MOUNTS_EVERY_S + 1))
        return out, made

    def test_a_chroot_bind_comes_and_goes_unsaid(self):
        sysm = {REAL: False}
        out, made = self.watch([sysm, {**sysm, "/srv/chroot/sys/fs/cgroup": False}, sysm,
                                {**sysm, "/srv/chroot/sys/fs/cgroup": True}])
        self.assertEqual((out, made), ([], []))

    def test_the_systems_one_still_counts(self):
        out, made = self.watch([{REAL: False}, {REAL: True}])
        self.assertEqual(len(out), 1)
        self.assertEqual(made[0][0], REAL)

    def test_no_options_inside_a_container(self):
        selfprotect._cgopts.update(at=None, opts=None, told=None)
        self.addCleanup(selfprotect._cgopts.update, {"at": None, "opts": None, "told": None})
        with mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(selfprotect, "cg_kind", lambda: "ns"), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: ["nsdelegate"]), \
                mock.patch.object(selfprotect, "_cg2_base", lambda cur: ["nsdelegate", "memory_recursiveprot"]), \
                mock.patch.object(cgroupfs, "restore_options", side_effect=AssertionError("repuso")):
            self.assertEqual(selfprotect.cg_options_findings(now=1.0), [])


class TheSmallOnes(_Copy):
    def test_the_brake_lets_go_only_of_a_gone_cgroup(self):
        from arx.modules import kbrake
        self.put("system.slice/x.scope/cgroup.procs", "5\n")
        self.assertTrue(kbrake._cg_has_procs("system.slice/x.scope"))
        self.assertFalse(kbrake._cg_has_procs("system.slice/ya-no.scope"))
        for err in (OSError(errno.EMFILE, "x"), cgroupfs.ViewError(errno.EXDEV, "a mount on the way", "x"),
                    selfprotect.NoTree(errno.ENODEV, "no cgroup2 root", "x")):
            with mock.patch.object(selfprotect, "_cg_text", side_effect=err):
                self.assertTrue(kbrake._cg_has_procs("system.slice/x.scope"), err)
        with mock.patch.object(selfprotect, "_cg_text", side_effect=OSError(errno.ENODEV, "x")):
            self.assertFalse(kbrake._cg_has_procs("system.slice/x.scope"))

    def test_the_root_itself(self):
        from arx.modules import bpflsm
        self.assertEqual(selfprotect._cg_stat(REAL).st_ino, os.stat(self.d).st_ino)
        self.assertEqual(bpflsm.cgroup_id("/"), os.stat(self.d).st_ino)

    def test_the_relay_says_what_it_could_not_guard(self):
        from arx.modules import bpflsm, gaterelay
        h = gaterelay.Hold.__new__(gaterelay.Hold)
        h.files, h.cg_keys = 3, []
        self.put("system.slice/arx-gate-relay.service/cgroup.kill")
        with mock.patch.object(bpflsm, "map_update", lambda *a: None), \
                mock.patch.object(bpflsm, "kernel_dev", lambda d: d):
            missing = h.guard_cgroup("/system.slice/arx-gate-relay.service")
        self.assertEqual(missing, len(gaterelay.CG_FILES) + len(gaterelay.CG_PARENT_FILES) - 1)


class ThePathInTheCopy(_Copy):
    """rev-cgvista2-l5 E1, E2 y E4: de la ruta a la de la copia, sin confundir una carpeta con otra."""

    def test_a_folder_ending_in_unified_is_itself(self):
        self.put("user.slice/u.service/xunified/y/cpu.stat", "a")
        self.put("user.slice/u.service/xy/cpu.stat", "b")
        self.assertEqual(selfprotect._cg_text(f"{REAL}/user.slice/u.service/xunified/y/cpu.stat"), "a")

    def test_the_unified_root_takes_off_only_its_prefix(self):
        self.put("system.slice/x/cpu.stat", "c")
        self.put("system.slice/unified/z", "d")
        with mock.patch.object(self.root, "path", f"{REAL}/unified"):
            self.assertEqual(selfprotect._cg_text(f"{REAL}/unified/system.slice/x/cpu.stat"), "c")
            self.assertEqual(selfprotect._cg_text(f"{REAL}/system.slice/unified/z"), "d")

    def test_a_first_level_cgroup_called_systemd(self):
        self.put("systemd/cpu.stat", "e")

        def other(kind):
            if kind == "v1":
                raise AssertionError("con cgroup2 en /sys/fs/cgroup, «systemd» es un cgroup suyo")
            return None
        with mock.patch.object(selfprotect, "_cg_other_root", other):
            self.assertEqual(selfprotect._cg_text(f"{REAL}/systemd/cpu.stat"), "e")

    def test_a_hybrid_is_not_unified(self):
        from arx.modules import netcover
        self.put("cgroup.controllers")
        self.mkdir("system.slice")
        self.assertTrue(selfprotect.cg_is_unified())
        self.assertTrue(netcover.unified_cgroups())
        with mock.patch.object(self.root, "path", f"{REAL}/unified"):
            self.assertFalse(selfprotect.cg_is_unified(), "la regla por nivel de cgroup no casaría")
            self.assertFalse(netcover.unified_cgroups())


class InsideAContainerToo(_Copy):
    """rev-cgvista2-l5 E3: en un contenedor, rootcheck, el congelador y el aviso, con la raíz de su espacio."""

    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(selfprotect, "_cg_root", lambda: None),
                  mock.patch.object(selfprotect, "_cg_other_root", lambda kind: self.root if kind == "ns" else None)):
            p.start()
            self.addCleanup(p.stop)

    def test_rootcheck_compares_with_its_cgroups(self):
        from arx.modules import rootcheck
        self.put("system.slice/x.service/cgroup.procs", "77\n")
        self.assertEqual(rootcheck.cgroup_pids(REAL), {77})

    def test_the_freezer_and_what_is_said(self):
        self.assertIsNone(selfprotect.cg_tree_why(), "se abre la de su espacio: no se dice que no se mira")
        self.assertEqual(selfprotect.cg_tree_dir(), selfprotect._NO_TREE, "una raíz por la ruta no es copia")
        copy = mock.Mock(how="open_tree", fd=9)
        with mock.patch.object(selfprotect, "_cg_other_root", lambda kind: copy if kind == "ns" else None):
            self.assertEqual(selfprotect.cg_tree_dir(), "/proc/self/fd/9")


class SmallOnesToo(_Copy):
    def test_an_admin_session_is_forgotten_only_when_it_is_gone(self):
        from arx.modules import privwatch
        self.mkdir("user.slice/user-1000.slice/session-3.scope")
        scope = "user.slice/user-1000.slice/session-3.scope"
        self.addCleanup(privwatch._admin_scopes.pop, scope, None)
        for err, kept in ((OSError(errno.EMFILE, "x"), True), (selfprotect.NoTree(errno.ENODEV, "x", "x"), True),
                          (OSError(errno.ENOENT, "x"), False)):
            privwatch._admin_scopes[scope] = 1
            with mock.patch.object(selfprotect, "_cg_stat", side_effect=err):
                self.assertEqual(scope in privwatch.kernel_state()["sessions"], kept, err)
        privwatch._admin_scopes[scope] = 1
        self.assertIn(scope, privwatch.kernel_state()["sessions"])     # está en la copia

    def test_a_root_that_failed_is_tried_again(self):
        selfprotect._cgother.clear()
        self.addCleanup(selfprotect._cgother.clear)
        tries, t = [], [100.0]

        def root(*a, **k):
            tries.append(1)
            if len(tries) == 1:
                raise OSError(errno.EMFILE, "x")
            return "raíz"
        with mock.patch.object(selfprotect, "cg_kind", lambda: "ns"), mock.patch.object(cgroupfs, "Root", root), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: t[0]):
            self.assertIsNone(selfprotect._cg_other_root("ns"))
            self.assertIsNone(selfprotect._cg_other_root("ns"))
            t[0] += selfprotect.CGROOT_RETRY_S + 1
            self.assertEqual(selfprotect._cg_other_root("ns"), "raíz")
        self.assertEqual(len(tries), 2)


class TheNewCgroupsWatch(unittest.TestCase):
    """cgnames._Watch.add: por la copia (con la barra final también en la raíz: /proc/self/fd/N es un enlace); sin
    copia, por la ruta (solo despierta)."""

    def paths(self, tree):
        from arx.modules import cgnames
        got = []
        libc = mock.Mock(inotify_init1=lambda flags: 3,
                         inotify_add_watch=lambda fd, path, mask: got.append(os.fsdecode(path)) or 1)
        with mock.patch.object(selfprotect, "cg_tree_dir", lambda: tree):
            w = cgnames._Watch(libc)
            self.assertTrue(w.add(""))
            self.assertTrue(w.add("system.slice"))
        return got

    def test_through_the_copy(self):
        self.assertEqual(self.paths("/proc/self/fd/7"), ["/proc/self/fd/7/", "/proc/self/fd/7/system.slice"])

    def test_without_a_copy_by_the_path(self):
        self.assertEqual(self.paths(selfprotect._NO_TREE), [f"{REAL}/", f"{REAL}/system.slice"])


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · rev-cgvista3: el superbloque de cgroup2 no se vuelve a montar desde fuera (sb_remount), los montajes de
cgroup2 de pid 1, del gate y del guardián siguen de escritura (se miran en el repaso y se reponen), las opciones de todo
el sistema siguen siendo las de al empezar, y el guardián contiene por un montaje propio de escritura.

Sin núcleo: el programa en el intérprete por bytes de test_0112_setlinks, mountinfo en ficheros temporales y las
llamadas al sistema simuladas.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_0112_lanzamiento_setattr import run_prog  # noqa: E402
from test_0112_setlinks import ByteVM  # noqa: E402

from arx import cgroupfs  # noqa: E402
from arx.modules import bpflsm, pkgdb, selfprotect  # noqa: E402

OFF = {"s_magic": 96, "s_dev": 16}
MAPS = {"protect": 3, "state": 4, "tries": 5}
KEYS = {"protect": 4, "state": 4, "tries": 4}
GUARD, ROOT, DEV, NOW = 500, 4242, 0x1B, 5_000_000_000


class TheRemountProgram(unittest.TestCase):
    """sb_remount del superbloque de cgroup2 del sistema (mount -o remount, fspick + RECONFIGURE): con el papel de los
    topes de encima (pid 1 pasa, Arx también, lo demás con la ventana)."""

    def kernel(self, pid, magic=bpflsm.CGROUP2_MAGIC, dev=DEV, sb=True, window=0, arg=0, want_dev=DEV):
        tables = {"protect": {struct.pack("<I", GUARD): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "state": {struct.pack("<I", 0): struct.pack("<QQ", window, 0)}}
        vm = ByteVM(MAPS, tables, KEYS, pid, task=[0x6000])
        base = vm.helper
        vm.helper = lambda n, r: NOW if n == bpflsm.HELPER_KTIME else base(n, r)
        ctx, block = 0x1000, 0x4000
        vm.put(ctx + 8 * arg, 8, block if sb else 0)
        vm.put(block + OFF["s_magic"], 8, magic)
        vm.put(block + OFF["s_dev"], 4, dev)
        code = bpflsm.remount_program(OFF, MAPS["protect"], MAPS["state"], MAPS["tries"], arg, want_dev)
        return run_prog(code, ctx, vm), tables

    def test_root_cannot(self):
        got, tables = self.kernel(ROOT)
        self.assertEqual(got, "deny")
        self.assertIn(bpflsm.try_key(ROOT, bpflsm.MOUNT_MARK), tables.get("tries", {}))
        self.assertEqual(self.kernel(ROOT, arg=1)[0], "deny")

    def test_pid_1_arx_and_the_window(self):
        self.assertEqual(self.kernel(1)[0], "allow")
        self.assertEqual(self.kernel(GUARD)[0], "allow")
        self.assertEqual(self.kernel(ROOT, window=NOW + 1)[0], "allow")
        self.assertEqual(self.kernel(ROOT, window=NOW - 1)[0], "deny")

    def test_other_superblocks(self):
        self.assertEqual(self.kernel(ROOT, magic=0xEF53)[0], "allow")             # otro sistema de ficheros
        self.assertEqual(self.kernel(ROOT, dev=DEV + 1)[0], "allow")              # el cgroup2 de un contenedor
        self.assertEqual(self.kernel(ROOT, sb=False)[0], "allow")
        self.assertEqual(self.kernel(ROOT, dev=DEV + 1, want_dev=None)[0], "deny")   # sin saber cuál: todos

    def test_it_is_said_as_a_mount(self):
        code = bpflsm.remount_program(OFF, 3, 4, 5, 0, DEV)
        marks = {imm for op, regs, _o, imm in (struct.unpack_from("<BBhi", code, k) for k in range(0, len(code), 8))
                 if op == 0xB7 and regs & 0xF == 7}
        self.assertEqual(marks, {bpflsm.MOUNT_MARK})


def _info(d, name, lines):
    path = os.path.join(d, name)
    with open(path, "w") as f:
        f.write("".join(lines))
    return path


class TheMountsOfCgroup2(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_their_flags_from_mountinfo(self):
        info = _info(self.d, "mi", [
            "25 1 0:23 / /sys rw,nosuid - sysfs sysfs rw\n",
            "30 25 0:27 / /sys/fs/cgroup rw,nosuid,nodev - cgroup2 cgroup2 rw,nsdelegate\n",
            "31 30 0:27 /system.slice /sys/fs/cgroup/system.slice ro,nosuid - cgroup2 cgroup2 rw,nsdelegate\n",
            "32 30 0:27 / /srv/con\\040espacio ro - cgroup2 cgroup2 rw\n",
            "33 30 0:27 / /sys/fs/cgroup ro,nosuid - cgroup2 cgroup2 rw,nsdelegate\n",   # encima del primero
            "40 25 0:28 / /mnt rw - tmpfs tmpfs rw\n"])
        self.assertEqual(cgroupfs.cgroup2_mounts(info), {"/sys/fs/cgroup": True,
                                                         "/sys/fs/cgroup/system.slice": True,
                                                         "/srv/con espacio": True})
        self.assertIsNone(cgroupfs.cgroup2_mounts(os.path.join(self.d, "no")), "no se pudo leer no es «ninguno»")
        self.assertEqual(cgroupfs.cgroup2_mounts(_info(self.d, "vacio", ["25 1 0:23 / /sys rw - sysfs sysfs rw\n"])), {})

    def test_the_device_of_the_superblock(self):
        info = _info(self.d, "mi", ["30 25 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"])
        self.assertEqual(cgroupfs.cgroup2_dev([info]), 27)
        info = _info(self.d, "mi2", ["30 25 259:3 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"])
        self.assertEqual(cgroupfs.cgroup2_dev([info]), (259 << 20) | 3)
        info = _info(self.d, "mi3", ["25 1 0:23 / /sys rw - sysfs sysfs rw\n"])
        self.assertIsNone(cgroupfs.cgroup2_dev([info]))
        info = _info(self.d, "mi4", ["30 25 x:y / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"])
        self.assertIsNone(cgroupfs.cgroup2_dev([info]))


class MakingItWritable(unittest.TestCase):
    """mount_setattr que quita el solo lectura; en el espacio de montajes de otro proceso, desde un hilo propio."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "1", "ns"))
        open(os.path.join(self.d, "1", "ns", "mnt"), "w").close()
        self.calls = []

    def sc(self, fail=None):
        def sc(nr, *args):
            self.calls.append((nr, threading.get_ident(), args))
            if nr == fail:
                raise OSError(1, "Operation not permitted")
            return 0
        return mock.patch.object(cgroupfs, "_syscall", sc)

    def attr(self, args):
        return struct.unpack("<QQQQ", args[3].raw)

    def test_in_its_own_space(self):
        with self.sc():
            cgroupfs.make_writable("/sys/fs/cgroup")
        (nr, who, args), = self.calls
        self.assertEqual((nr, who), (cgroupfs.SYS_MOUNT_SETATTR, threading.get_ident()))
        self.assertEqual((args[0].value, args[1].value, args[2].value), (-100, b"/sys/fs/cgroup", 0))
        self.assertEqual(self.attr(args), (0, cgroupfs.MOUNT_ATTR_RDONLY, 0, 0), "solo quita el solo lectura")
        self.assertEqual(args[4].value, 32)

    def test_in_the_space_of_pid_1_from_a_thread_of_its_own(self):
        with self.sc(), mock.patch.object(cgroupfs, "_arch", lambda: "x86_64"):
            cgroupfs.make_writable("/sys/fs/cgroup", 1, proc=self.d)
        self.assertEqual([c[0] for c in self.calls], [272, 308, cgroupfs.SYS_MOUNT_SETATTR])
        self.assertEqual(self.calls[0][2][0].value, cgroupfs.CLONE_FS)
        self.assertEqual(self.calls[1][2][1].value, cgroupfs.CLONE_NEWNS)
        self.assertEqual(len({c[1] for c in self.calls}), 1)
        self.assertNotEqual(self.calls[0][1], threading.get_ident(), "el hilo que llama no cambia de espacio")

    def test_the_numbers_of_aarch64(self):
        with self.sc(), mock.patch.object(cgroupfs, "_arch", lambda: "aarch64"):
            cgroupfs.make_writable("/sys/fs/cgroup", 1, proc=self.d)
        self.assertEqual([c[0] for c in self.calls], [97, 268, cgroupfs.SYS_MOUNT_SETATTR])

    def test_what_fails_is_said(self):
        with self.sc(fail=308), mock.patch.object(cgroupfs, "_arch", lambda: "x86_64"):
            with self.assertRaises(OSError):
                cgroupfs.make_writable("/sys/fs/cgroup", 1, proc=self.d)
        self.assertNotIn(cgroupfs.SYS_MOUNT_SETATTR, [c[0] for c in self.calls], "fuera de su espacio, nada")
        with self.sc(), mock.patch.object(cgroupfs, "_arch", lambda: "x86_64"):
            with self.assertRaises(OSError):
                cgroupfs.make_writable("/sys/fs/cgroup", 2, proc=self.d)          # sin /proc/2/ns/mnt
        with mock.patch.object(cgroupfs, "_arch", lambda: "riscv64"):
            with self.assertRaises(OSError):
                cgroupfs.make_writable("/sys/fs/cgroup", 1, proc=self.d)

    def test_a_thread_that_does_not_end(self):
        gate = threading.Event()
        self.addCleanup(gate.set)

        def stuck(nr, *args):
            gate.wait(5)
            return 0
        with mock.patch.object(cgroupfs, "_syscall", stuck), mock.patch.object(cgroupfs, "_arch", lambda: "x86_64"):
            with self.assertRaises(OSError):
                cgroupfs.make_writable("/sys/fs/cgroup", 1, timeout=0.05, proc=self.d)


class AWritableMountOfItsOwn(unittest.TestCase):
    """El guardián contiene por la raíz de cgroup2 en un montaje propio de escritura (open_tree + mount_setattr)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        cgroupfs._own_rw.update(fd=None, why=None)
        self.addCleanup(self.reset)
        self.calls = []

    def reset(self):
        if cgroupfs._own_rw["fd"] is not None:
            os.close(cgroupfs._own_rw["fd"])
        cgroupfs._own_rw.update(fd=None, why=None)

    def sc(self, open_tree=True):
        def sc(nr, *args):
            self.calls.append((nr, args))
            if nr == cgroupfs.SYS_OPEN_TREE:
                if not open_tree:
                    raise OSError(38, "Function not implemented")
                return os.open(self.d, os.O_RDONLY)
            return 0
        return mock.patch.object(cgroupfs, "_syscall", sc)

    def test_open_tree_and_writable(self):
        with self.sc(), mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            got = cgroupfs.writable_root()
            self.assertEqual(cgroupfs.writable_root(), got, "una vez")
        self.assertEqual(got, f"/proc/self/fd/{cgroupfs._own_rw['fd']}")
        self.assertEqual([c[0] for c in self.calls], [cgroupfs.SYS_OPEN_TREE, cgroupfs.SYS_MOUNT_SETATTR])
        ot, ms = self.calls[0][1], self.calls[1][1]
        self.assertEqual((ot[1].value, ot[2].value & 0x8001), (b"/sys/fs/cgroup", cgroupfs.OPEN_TREE_CLONE))
        self.assertEqual((ms[1].value, ms[2].value), (b"", cgroupfs.AT_EMPTY_PATH))
        self.assertEqual(struct.unpack("<QQQQ", ms[3].raw)[1], cgroupfs.MOUNT_ATTR_RDONLY)
        self.assertEqual(os.fstat(cgroupfs._own_rw["fd"]).st_ino, os.stat(self.d).st_ino)

    def test_a_kernel_without_mount_setattr(self):
        """Núcleo 5.2 a 5.11: sin mount_setattr, el clon vale si ya es de escritura; de solo lectura, no."""
        def sc(nr, *args):
            self.calls.append((nr, args))
            if nr == cgroupfs.SYS_OPEN_TREE:
                return os.open(self.d, os.O_RDONLY)
            raise OSError(errno.ENOSYS, "Function not implemented")
        with mock.patch.object(cgroupfs, "_syscall", sc), \
                mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            self.assertIsNotNone(cgroupfs.writable_root())
        self.reset()
        ro = mock.Mock(f_flag=os.ST_RDONLY)
        with mock.patch.object(cgroupfs, "_syscall", sc), mock.patch.object(cgroupfs.os, "fstatvfs", lambda fd: ro), \
                mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            self.assertIsNone(cgroupfs.writable_root())

    def test_never_by_mounting_cgroup2(self):
        with self.sc(open_tree=False), mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            self.assertIsNone(cgroupfs.writable_root())
        self.assertEqual([c[0] for c in self.calls], [cgroupfs.SYS_OPEN_TREE])
        self.assertIn("not implemented", cgroupfs._own_rw["why"])

    def test_only_the_real_root(self):
        with self.sc(), mock.patch.object(cgroupfs, "fstype", lambda fd: 0x01021994):
            self.assertIsNone(cgroupfs.writable_root())
        self.assertEqual(cgroupfs._own_rw["why"], "not cgroup2")
        open(os.path.join(self.d, "cgroup.events"), "w").close()
        with self.sc(), mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            self.assertIsNone(cgroupfs.writable_root())
        self.assertIn("not the root", cgroupfs._own_rw["why"])

    def test_the_guardian_contains_through_it(self):
        from arx.modules import guard, response
        from arx.modules.response import freezer
        self.addCleanup(freezer._OWN_CG.__setitem__, 0, None)
        with mock.patch.object(cgroupfs, "writable_root", lambda path="/sys/fs/cgroup": "/proc/self/fd/9"):
            self.assertEqual(guard._own_cgroup_mount(), "/proc/self/fd/9")
        self.assertEqual(freezer._cgfs(), "/proc/self/fd/9")
        freezer._OWN_CG[0] = None
        with mock.patch.object(cgroupfs, "writable_root", lambda path="/sys/fs/cgroup": None):
            self.assertIsNone(guard._own_cgroup_mount())
        self.assertEqual(freezer._cgfs(), response.CGROUP_FS, "sin él, la ruta")

    def test_what_the_containment_writes_goes_through_it(self):
        from arx.modules.response import freezer
        d, cell = os.path.join(self.d, "own"), "system.slice/arxconfine.slice/h-1"
        os.makedirs(os.path.join(d, cell))
        open(os.path.join(d, cell, "cgroup.freeze"), "w").close()
        self.addCleanup(freezer._OWN_CG.__setitem__, 0, None)
        freezer.use_cgroup_root(d)
        with mock.patch.object(freezer, "CGROUP_FS", os.path.join(self.d, "nowhere")):
            self.assertTrue(freezer._freeze_cgroup(cell, True))
        with open(os.path.join(d, cell, "cgroup.freeze")) as f:
            self.assertEqual(f.read(), "1")
        self.assertNotIn("{CGROUP_FS}", open(freezer.__file__, encoding="utf-8").read(), "todo por _cgfs()")


class TheMountsAreWatched(unittest.TestCase):
    """Los montajes de cgroup2 que eran de escritura y pasan a solo lectura (mount_setattr no pide permiso a nadie): se
    reponen y se dice."""

    def setUp(self):
        selfprotect._cgmounts.clear()
        self.addCleanup(selfprotect._cgmounts.clear)
        self.made = []
        p = mock.patch.object(selfprotect, "_host_pid1", lambda: False)   # como en un contenedor; el host, aparte
        p.start()
        self.addCleanup(p.stop)

    def watch(self, views, fail=False, rounds=None, who="pid1", pid=1):
        it = iter(views)
        last = [None]

        def mounts(path):
            try:
                last[0] = next(it)
            except StopIteration:
                pass
            return dict(last[0])

        def writable(path, pid=None, **k):
            self.made.append((path, pid))
            if fail:
                raise OSError(1, "Operation not permitted")
        out = []
        with mock.patch.object(cgroupfs, "cgroup2_mounts", mounts), mock.patch.object(cgroupfs, "make_writable",
                                                                                         writable):
            for i in range(rounds or len(views)):
                out += selfprotect.cg_mounts_watch(who, pid, now=100.0 + i * selfprotect.CG_MOUNTS_EVERY_S)
        return out

    def test_read_only_later_is_put_back(self):
        rw, ro = {"/sys/fs/cgroup": False}, {"/sys/fs/cgroup": True}
        ev = self.watch([rw, ro, rw])
        self.assertEqual(self.made, [("/sys/fs/cgroup", 1)])
        self.assertEqual([(e["who"], e["mount"], e["restored"]) for e in ev], [("pid1", "/sys/fs/cgroup", True)])
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "high")
        self.assertIn("en el espacio de montajes de systemd (PID 1), pasó a solo lectura", f["detail"])
        self.assertIn("-N 1", f["why"])

    def test_it_says_if_it_could_not(self):
        rw, ro = {"/sys/fs/cgroup": False}, {"/sys/fs/cgroup": True}
        ev = self.watch([rw, ro, ro, ro], fail=True)
        self.assertEqual(len(ev), 1, "una vez por episodio")
        self.assertFalse(ev[0]["restored"])
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("no pudo volver a dejarlo de escritura: Operation not permitted", f["detail"])
        selfprotect._cgmounts.clear()
        self.made.clear()
        ev = self.watch([rw, ro, ro])                           # puesto, pero vuelve a leerse de solo lectura
        self.assertEqual((len(ev), ev[0]["restored"], ev[0]["why"]), (1, False, "still read-only"))

    def test_another_episode_is_said_again(self):
        rw, ro = {"/sys/fs/cgroup": False}, {"/sys/fs/cgroup": True}
        ev = self.watch([rw, ro, rw, ro, rw])
        self.assertEqual(len(ev), 2)
        selfprotect._cgmounts.clear()
        ev = self.watch([rw, ro, ro, rw, ro, ro], fail=True)   # no se pudo; alguien lo deja bien; y otra vez
        self.assertEqual(len(ev), 2)

    def test_pid_1_of_the_host_is_always_writable(self):
        """rev-cgvista3 (revisión, C3): fuera de un contenedor, el de pid 1 de solo lectura ya en la primera mirada no
        es «así estaba»; tampoco uno nuevo. En otro espacio, sí."""
        ro, rw = {"/sys/fs/cgroup": True}, {"/sys/fs/cgroup": False}
        with mock.patch.object(selfprotect, "_host_pid1", lambda: True):
            ev = self.watch([ro, rw])
            self.assertEqual([(e["mount"], e["restored"]) for e in ev], [("/sys/fs/cgroup", True)])
            selfprotect._cgmounts.clear()
            ev = self.watch([rw, {**rw, "/x": True}, {**rw, "/x": False}])
            self.assertEqual([e["mount"] for e in ev], ["/x"])
            selfprotect._cgmounts.clear()
            self.made.clear()
            self.assertEqual(self.watch([ro, ro], who="guardian", pid=None), [])

    def test_one_that_is_gone_is_said(self):
        """rev-cgvista3 (revisión, C2): uno de escritura que ya no está (desmontado), en crítico, una vez por episodio;
        también si queda otro cgroup2 en otro sitio."""
        rw = {"/sys/fs/cgroup": False}
        for gone in ({}, {"/run/otro": False}):
            selfprotect._cgmounts.clear()
            ev = [e for e in self.watch([rw, gone, gone, rw, gone]) if e["mount"] == "/sys/fs/cgroup"]
            self.assertEqual([(e["mount"], e.get("gone")) for e in ev], [("/sys/fs/cgroup", True)] * 2, gone)
        f = selfprotect.findings(ev[:1])[0]
        self.assertEqual((f["sev"], f["fp_key"]), ("crit", "self_tamper|cggone|pid1|/sys/fs/cgroup"))
        self.assertIn("se desmontó", f["detail"])

    def test_unreadable_is_not_none(self):
        with mock.patch.object(cgroupfs, "cgroup2_mounts", lambda path: None):
            self.assertEqual(selfprotect.cg_mounts_watch("pid1", 1, now=0.0), [])
        self.assertIsNone(selfprotect._cgmounts["pid1"]["base"])

    def test_read_only_from_the_start_is_left_alone(self):
        """Un contenedor sin privilegios tiene /sys/fs/cgroup de solo lectura: así se queda."""
        ro = {"/sys/fs/cgroup": True}
        self.assertEqual(self.watch([ro, ro, ro]), [])
        self.assertEqual(self.made, [])

    def test_a_new_mount_as_it_comes(self):
        base = {"/sys/fs/cgroup": False}
        ev = self.watch([base, {**base, "/x": True}, {**base, "/y": False}, {**base, "/y": True}])
        self.assertEqual([e["mount"] for e in ev], ["/y"])

    def test_every_so_often(self):
        rw, ro = {"/sys/fs/cgroup": False}, {"/sys/fs/cgroup": True}
        it = iter([rw, ro, rw])
        with mock.patch.object(cgroupfs, "cgroup2_mounts", lambda path: dict(next(it))), \
                mock.patch.object(cgroupfs, "make_writable", lambda *a, **k: None):
            self.assertEqual(selfprotect.cg_mounts_watch("gate", None, now=100.0), [])
            self.assertEqual(selfprotect.cg_mounts_watch("gate", None, now=100.0 + selfprotect.CG_MOUNTS_EVERY_S - 1),
                             [])
            ev = selfprotect.cg_mounts_watch("gate", None, now=100.0 + selfprotect.CG_MOUNTS_EVERY_S)
        self.assertEqual(len(ev), 1)

    def test_which_mountinfo(self):
        asked = []
        with mock.patch.object(cgroupfs, "cgroup2_mounts", lambda path: asked.append(path) or {}):
            selfprotect.cg_mounts_watch("pid1", 1, now=0.0)
            selfprotect.cg_mounts_watch("gate", None, now=0.0)
        self.assertEqual(asked, ["/proc/1/mountinfo", "/proc/self/mountinfo"])

    def test_the_guardian_looks_at_pid_1_and_its_own(self):
        asked = []

        def watch(who, pid=None, now=None):
            asked.append((who, pid))
            return [{"at": 0, "action": "self_cgroup_mount", "who": who, "mount": "/sys/fs/cgroup", "restored": True}]
        with mock.patch.object(selfprotect, "cg_mounts_watch", watch), \
                mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(selfprotect.os, "geteuid", lambda: 0, create=True):
            got = selfprotect.cg_mount_findings()
        self.assertEqual(asked, [("pid1", 1), ("guardian", None)])
        self.assertEqual([f["fp_key"] for f in got], ["self_tamper|cgmount|pid1|/sys/fs/cgroup",
                                                      "self_tamper|cgmount|guardian|/sys/fs/cgroup"])
        self.assertIn("del guardián de Arx", got[1]["detail"])
        with mock.patch.object(selfprotect, "cg_mounts_watch", watch), \
                mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(selfprotect.os, "geteuid", lambda: 1000, create=True):
            self.assertEqual(selfprotect.cg_mount_findings(), [])

    def test_in_each_sweep_of_the_guardian(self):
        mark = {"sev": "high", "kind": "self_tamper", "detail": "x", "fp_key": "self_tamper|cgmount|pid1|/x"}
        sp = selfprotect
        with mock.patch.object(sp, "ask_gate", lambda req: {}), \
                mock.patch.object(sp, "gate_restart_findings", lambda st: []), \
                mock.patch.object(sp, "gate_health_findings", lambda st: []), \
                mock.patch.object(sp, "relay_findings", lambda: []), \
                mock.patch.object(sp, "guardian_hold_sets", lambda st: None), \
                mock.patch.object(sp, "cg_mount_findings", lambda: [mark]), \
                mock.patch.object(sp, "self_identity_findings", lambda: []), \
                mock.patch.object(sp, "_window_unknown", lambda st: False), \
                mock.patch.object(sp, "keep_units", lambda cfg, st, wait=False: []), \
                mock.patch.object(sp, "_keep_dropin", lambda cfg, st, wait=False: []), \
                mock.patch("arx.accounts.untaken_findings", lambda: []):
            self.assertIn(mark, sp.keep_dropin({}))


class TheGateWatches(unittest.TestCase):
    """En el gate: las opciones de todo el sistema que había al empezar (montar cgroup2 otra vez sin ellas las quita) y
    los montajes de cgroup2 de su espacio de montajes."""

    def setUp(self):
        selfprotect._cgmounts.clear()
        self.addCleanup(selfprotect._cgmounts.clear)
        cgroupfs._restored.clear()
        self.addCleanup(cgroupfs._restored.clear)
        p = mock.patch.object(pkgdb, "NO_PROCESSES", True)
        p.start()
        self.addCleanup(p.stop)

    def run_gate(self, opts, again=None, fail=False, mounts=None):
        k = selfprotect.Keeper({})
        st: dict = {}
        it = iter(opts)
        put = []

        def restore(want):
            put.append(list(want))
            if fail:
                raise OSError(1, "Operation not permitted")
            return want if again is None else again
        with mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: next(it)), \
                mock.patch.object(cgroupfs, "restore_options", restore), \
                mock.patch.object(selfprotect, "cg_mounts_watch",
                                  lambda who, pid=None, now=None: list(mounts or []) if who == "gate" else 1 / 0):
            for i in range(len(opts)):
                k._cg_watch(st, now=100.0 + i * selfprotect.CG_MOUNTS_EVERY_S)
        return [e for e in k.events if e["action"] in ("self_cgroup_options", "self_cgroup_mount")], put

    def test_the_options_are_put_back(self):
        start = ["nsdelegate", "memory_recursiveprot"]
        ev, put = self.run_gate([start, start, [], start])
        self.assertEqual(put, [start])
        self.assertEqual(len(ev), 1, "una vez por cambio")
        ev, put = self.run_gate([start, [], [], []])
        self.assertEqual(len(put), 3, "repuestas y otra vez cambiadas: otro cambio, se reponen otra vez (C1)")
        self.assertEqual((ev[0]["was"], ev[0]["found"], ev[0]["restored"]), (sorted(start), [], True))
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "high")
        self.assertIn("el gate de Arx las repuso", f["detail"])
        ev, put = self.run_gate([start, [], start, []])
        self.assertEqual(len(ev), 2, "otro cambio, otra vez")

    def test_said_in_critical_if_they_did_not_come_back(self):
        start = ["nsdelegate"]
        ev, _put = self.run_gate([start, []], again=[])
        self.assertEqual((ev[0]["restored"], ev[0]["why"]), (False, "still —"))
        self.assertEqual(selfprotect.findings(ev)[0]["sev"], "crit")
        ev, _put = self.run_gate([start, [], [], []], fail=True)
        self.assertEqual(len(ev), 1, "lo que no se pudo reponer, una vez por lo que se encontró")
        self.assertEqual(ev[0]["why"], "Operation not permitted")
        self.assertIn("no pudo reponerlas: Operation not permitted", selfprotect.findings(ev)[0]["detail"])

    def test_from_what_was_there_before_its_own_mount(self):
        """Si el respaldo con fsmount tuvo que reponer, lo de antes de montar es lo que vale."""
        cgroupfs._restored[:] = [{"was": ["nsdelegate"], "found": [], "restored": False}]
        ev, put = self.run_gate([[], []])
        self.assertEqual(put, [["nsdelegate"]])

    def test_no_options_no_cgroup2(self):
        ev, put = self.run_gate([["nsdelegate"], None, None])
        self.assertEqual((ev, put), ([], []))

    def test_its_own_mounts_too(self):
        m = {"at": 0, "action": "self_cgroup_mount", "who": "gate", "mount": "/sys/fs/cgroup/system.slice/x",
             "restored": True}
        ev, _put = self.run_gate([["nsdelegate"]], mounts=[m])
        self.assertEqual(ev, [m])

    def test_every_so_often_and_only_in_the_gate(self):
        k = selfprotect.Keeper({})
        st: dict = {}
        n = []
        with mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: n.append(1) or ["nsdelegate"]), \
                mock.patch.object(selfprotect, "cg_mounts_watch", lambda *a, **kw: []):
            k._cg_watch(st, now=100.0)
            k._cg_watch(st, now=100.0 + selfprotect.CG_MOUNTS_EVERY_S - 1)
            self.assertEqual(len(n), 1)
            k._cg_watch(st, now=100.0 + selfprotect.CG_MOUNTS_EVERY_S)
            self.assertEqual(len(n), 2)
            with mock.patch.object(pkgdb, "NO_PROCESSES", False):
                k._cg_watch(st, now=1000.0)
            self.assertEqual(len(n), 2, "fuera del gate, nada")

    def test_from_the_sweep(self):
        k = selfprotect.Keeper({})
        seen = []
        selfprotect._cgfiles_view.update(units=("arx-gate.service",), verified=True, real=True, why=None,
                                         members={}, how="open_tree", kind=None)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False,
                                                           "members": {}, "how": None, "kind": None})
        with mock.patch.object(selfprotect.Keeper, "_cg_watch", lambda self, st, now=None: seen.append(st)), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {}):
            k._cgview_blind()
        self.assertEqual(len(seen), 1)
        selfprotect._cgfiles_view.update(real=False)
        with mock.patch.object(selfprotect.Keeper, "_cg_watch", lambda self, st, now=None: seen.append(st)):
            k._cgview_blind()
        self.assertEqual(len(seen), 1, "un árbol de prueba: no")


class WhereTheGateRuns(unittest.TestCase):
    """rev-cgvista3 (4): «ns» (no aplica) solo si pid 1 está en el mismo espacio de cgroups que no es el inicial; si no
    se puede saber o el espacio es solo del gate, «private», en crítico."""

    def kinds(self, mine, pid1, getpid=4242):
        real = os.stat

        def stat(path, *a, **k):
            if path == "/proc/self/ns/cgroup":
                return os.stat_result((0, mine, 0, 0, 0, 0, 0, 0, 0, 0))
            if path == "/proc/1/ns/cgroup":
                if pid1 is None:
                    raise PermissionError(13, "Permission denied")
                return os.stat_result((0, pid1, 0, 0, 0, 0, 0, 0, 0, 0))
            return real(path, *a, **k)
        with mock.patch.object(selfprotect.os, "stat", stat), mock.patch.object(selfprotect.os, "getpid", lambda: getpid):
            return selfprotect.cg_kind()

    def test_the_kinds(self):
        ns = 4026532111
        self.assertEqual(self.kinds(ns, ns), "ns")
        self.assertEqual(self.kinds(ns, selfprotect.INIT_CGROUP_NS), "private")   # ProtectControlGroups=private
        self.assertEqual(self.kinds(ns, None), "private")                         # no se puede saber
        self.assertEqual(self.kinds(ns, ns, getpid=1), "private")                 # PrivatePIDs=: /proc/1 es el gate

    def test_said_once_in_critical(self):
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update(units=(), verified=False, real=True, why="x", members={}, how=None,
                                         kind="private")
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False,
                                                           "members": {}, "how": None, "kind": None, "why": None})
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            for _ in range(3):
                k._cgview_blind()
        ev = [e for e in k.events if e["action"].startswith("self_cgroup")]
        self.assertEqual([e["action"] for e in ev], ["self_cgroup_private"])
        f = selfprotect.findings(ev)[0]
        self.assertEqual((f["sev"], f["fp_key"]), ("crit", "self_tamper|cgprivate"))
        self.assertIn("espacio de cgroups propio", f["detail"])


class TheGuardiansMainProcess(unittest.TestCase):
    """rev-cgvista3: el proceso principal del guardián, el comprobado (_main_pid), no el que dice systemd."""

    def blind(self, members, rounds=2):
        both = ("arx.service", "arx-gate.service")
        me = os.getpid()
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update(units=both, verified=True, real=True, why=None, how="open_tree",
                                         members={"arx-gate.service": (me,), "arx.service": members}, kind=None)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "members": {}, "real": False})
        show = {"ActiveState": "active", "MainPID": "500"}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: show), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 700):
            for _ in range(rounds):
                k._cgview_blind()
        return [e["missing"] for e in k.events if e["action"] == "self_cgroup_blind"]

    def test_the_checked_one(self):
        self.assertEqual(self.blind((700,)), [])
        self.assertEqual(self.blind((500,)), [["arx.service"]])


class NoFsmountInACgroupNamespace(unittest.TestCase):
    """En un espacio de cgroups que no es el inicial, fsmount daría la raíz de ese espacio: no se monta."""

    def test_it_is_not_mounted(self):
        real = os.stat

        def stat(path, *a, **k):
            if path == "/proc/self/ns/cgroup":
                return os.stat_result((0, 4026532111, 0, 0, 0, 0, 0, 0, 0, 0))
            return real(path, *a, **k)

        def sc(nr, *args):
            if nr == cgroupfs.SYS_OPEN_TREE:
                raise OSError(1, "Operation not permitted")
            raise AssertionError("montó cgroup2")
        with mock.patch.object(cgroupfs.sys, "platform", "linux"), mock.patch.object(cgroupfs.os, "stat", stat), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: ["nsdelegate"]), \
                mock.patch.object(cgroupfs, "_syscall", sc):
            with self.assertRaises(OSError) as e:
                cgroupfs.detached_cgroup2()
        self.assertIn("in a cgroup namespace", str(e.exception))

    def test_in_the_initial_one_it_is(self):
        real = os.stat
        made = []

        def stat(path, *a, **k):
            if path == "/proc/self/ns/cgroup":
                return os.stat_result((0, cgroupfs.INIT_CGROUP_NS, 0, 0, 0, 0, 0, 0, 0, 0))
            return real(path, *a, **k)

        def sc(nr, *args):
            made.append(nr)
            if nr == cgroupfs.SYS_OPEN_TREE:
                raise OSError(1, "Operation not permitted")
            return {cgroupfs.SYS_FSOPEN: 40, cgroupfs.SYS_FSMOUNT: 41}.get(nr, 0)
        with mock.patch.object(cgroupfs.sys, "platform", "linux"), mock.patch.object(cgroupfs.os, "stat", stat), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: ["nsdelegate"]), \
                mock.patch.object(cgroupfs, "_syscall", sc), mock.patch.object(cgroupfs.os, "close", lambda fd: None):
            self.assertEqual(cgroupfs.detached_cgroup2(), (41, "fsmount"))
        self.assertIn(cgroupfs.SYS_FSMOUNT, made)


class WhatIsSaidOutsideTheGate(unittest.TestCase):
    """rev-cgvista3 (bajo): lo que repuso el respaldo con fsmount en el guardián o en la línea de órdenes también se
    dice (en el gate lo dice su evento); una vez por reposición."""

    def setUp(self):
        cgroupfs._restored.clear()
        self.addCleanup(cgroupfs._restored.clear)
        selfprotect._restored_said[0] = None
        self.addCleanup(selfprotect._restored_said.__setitem__, 0, None)

    def test_once_to_the_guardian_and_to_a_terminal(self):
        told, printed = [], []
        cgroupfs._restored[:] = [{"was": ["nsdelegate"], "found": [], "restored": True}]
        tty = mock.Mock(isatty=lambda: True, write=lambda s: printed.append(s), flush=lambda: None)
        with mock.patch.object(selfprotect.vitals, "report", lambda f: told.append(f)), \
                mock.patch.object(selfprotect.sys, "stderr", tty), mock.patch.object(pkgdb, "NO_PROCESSES", False):
            selfprotect._say_restored()
            selfprotect._say_restored()
        self.assertEqual(len(told), 1)
        self.assertEqual(told[0]["fp_key"], "self_tamper|cgoptions")
        self.assertIn("las ha repuesto", "".join(printed))

    def test_not_in_the_gate_nor_without_anything(self):
        told = []
        with mock.patch.object(selfprotect.vitals, "report", lambda f: told.append(f)):
            selfprotect._say_restored()
            cgroupfs._restored[:] = [{"was": ["nsdelegate"], "found": [], "restored": True}]
            with mock.patch.object(pkgdb, "NO_PROCESSES", True):
                selfprotect._say_restored()
        self.assertEqual(told, [])

    def test_without_a_terminal_only_the_guardian(self):
        told, printed = [], []
        cgroupfs._restored[:] = [{"was": ["nsdelegate"], "found": [], "restored": False, "why": "x"}]
        notty = mock.Mock(isatty=lambda: False, write=lambda s: printed.append(s), flush=lambda: None)
        with mock.patch.object(selfprotect.vitals, "report", lambda f: told.append(f)), \
                mock.patch.object(selfprotect.sys, "stderr", notty), mock.patch.object(pkgdb, "NO_PROCESSES", False):
            selfprotect._say_restored()
        self.assertEqual((len(told), told[0]["sev"], printed), (1, "crit", []))

    def test_when_the_root_is_opened(self):
        said = []
        selfprotect._cgroot.update(root=None, why=None, kind=None, at=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None, "kind": None, "at": None})
        with mock.patch.object(selfprotect, "_open_cg_root", lambda: (mock.Mock(fd=3, how="fsmount"), None)), \
                mock.patch.object(selfprotect, "_say_restored", lambda: said.append(1)):
            selfprotect._cg_root()
        self.assertEqual(said, [1])


if __name__ == "__main__":
    unittest.main()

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
import io  # noqa: E402
import json  # noqa: E402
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

from arx import cgroupfs, tpmseal  # noqa: E402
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
        self.assertIn(bpflsm.try_key(ROOT, bpflsm.CGOPTS_MARK), tables.get("tries", {}))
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
        self.assertEqual(marks, {bpflsm.CGOPTS_MARK})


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
        others = set(threading.enumerate()) - {threading.current_thread()}   # hilos que ya estaban: no son de aquí

        def sc(nr, *args):
            if threading.current_thread() in others:
                raise OSError(1, "Operation not permitted")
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
    """El guardián contiene por la raíz de cgroup2 en una copia separada y de escritura (Root con clone y writable:
    open_tree + mount_setattr), abierta una vez. Nunca montando cgroup2 otra vez."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        cgroupfs._own_rw.update(root=None, why=None)
        self.addCleanup(self.reset)
        self.calls = []

    def reset(self):
        if cgroupfs._own_rw["root"] is not None:
            cgroupfs._own_rw["root"].close()
        cgroupfs._own_rw.update(root=None, why=None)

    def patches(self, clone=True, magic=cgroupfs.CGROUP2_SUPER_MAGIC):
        def tree(path):
            self.calls.append(("open_tree", path))
            if not clone:
                raise OSError(errno.ENOSYS, "open_tree")
            return os.open(self.d, os.O_RDONLY)
        return [mock.patch.object(cgroupfs, "open_tree_clone", tree),
                mock.patch.object(cgroupfs, "mount_writable", lambda fd: self.calls.append(("writable", fd))),
                mock.patch.object(cgroupfs, "fstype", lambda fd: magic),
                mock.patch.object(cgroupfs, "CGROUP2_ROOT_INO", os.stat(self.d).st_ino)]

    def run_with(self, ps, fn):
        for p in ps:
            p.start()
        try:
            return fn()
        finally:
            for p in reversed(ps):
                p.stop()

    def test_a_copy_of_its_own_and_writable(self):
        got = self.run_with(self.patches(), lambda: (cgroupfs.writable_root(self.d), cgroupfs.writable_root(self.d)))
        self.assertEqual(got[0], got[1], "una vez")
        self.assertEqual(got[0], f"/proc/self/fd/{cgroupfs._own_rw['root'].fd}")
        self.assertEqual([c[0] for c in self.calls], ["open_tree", "writable"])

    def test_without_open_tree_none_and_never_mounting_cgroup2(self):
        self.assertIsNone(self.run_with(self.patches(clone=False), lambda: cgroupfs.writable_root(self.d)))
        self.assertIn("open_tree", cgroupfs._own_rw["why"])

    def test_only_cgroup2(self):
        self.assertIsNone(self.run_with(self.patches(magic=0x01021994), lambda: cgroupfs.writable_root(self.d)))

    def test_the_guardian_contains_through_it(self):
        from arx.modules import guard
        from arx.modules.response import freezer
        self.addCleanup(freezer._OWN_CG.__setitem__, 0, None)
        with mock.patch.object(cgroupfs, "writable_root", lambda path="/sys/fs/cgroup": "/proc/self/fd/9"):
            self.assertEqual(guard._own_cgroup_mount(), "/proc/self/fd/9")
        self.assertEqual(freezer._cgfs(), "/proc/self/fd/9")
        freezer._OWN_CG[0] = None
        with mock.patch.object(cgroupfs, "writable_root", lambda path="/sys/fs/cgroup": None):
            self.assertIsNone(guard._own_cgroup_mount())
        with mock.patch.object(selfprotect, "cg_tree_dir", lambda: "/proc/self/fd/7"):
            self.assertEqual(freezer._cgfs(), "/proc/self/fd/7", "sin ella, la copia de la raíz abierta; nunca la ruta")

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
            ev = self.watch([rw, {**rw, "/sys/fs/cgroup/unified": True}, {**rw, "/sys/fs/cgroup/unified": False}])
            self.assertEqual([e["mount"] for e in ev], ["/sys/fs/cgroup/unified"])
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
        """El unified/ de un híbrido que llega después cuenta como llega; uno de otro sitio (el /sys de un chroot), ni
        se dice ni se toca (rev-cgvista2-l5, D3)."""
        base, unified = {"/sys/fs/cgroup": False}, "/sys/fs/cgroup/unified"
        ev = self.watch([base, {**base, "/srv/c/sys/fs/cgroup": True}, {**base, unified: False},
                         {**base, unified: True}])
        self.assertEqual([e["mount"] for e in ev], [unified])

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


class TheGuardianPutsTheOptionsBack(unittest.TestCase):
    """Las opciones de todo el sistema de cgroup2: las mira y las repone el guardián (el gate no reconfigura
    superbloques), contra las de este arranque (las que vio el primero, con su boot_id)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.systemd: list = []        # lo que systemd puso al montar (nada: no se sabe)
        self.state = tempfile.mkdtemp()                 # la llave de la base y el arranque en que se apuntó
        self.addCleanup(shutil.rmtree, self.state, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.state})
        env.start()
        self.addCleanup(env.stop)
        for known in (tpmseal._keys, tpmseal._fresh):   # la llave que este proceso abrió para otro directorio
            p = mock.patch.dict(known, {}, clear=True)
            p.start()
            self.addCleanup(p.stop)
        self.restart()
        self.addCleanup(self.restart)
        for p in (mock.patch.object(selfprotect.config, "run_dir", lambda: __import__("pathlib").Path(self.d)),
                  mock.patch.object(selfprotect, "_boot_id", lambda: "arranque-1"),
                  mock.patch.object(selfprotect.sys, "platform", "linux"),
                  mock.patch.object(selfprotect.os, "geteuid", lambda: 0, create=True),
                  mock.patch.object(selfprotect, "_cg2_expected", lambda: list(self.systemd)),
                  mock.patch.object(selfprotect, "cg_kind", lambda: None)):    # en el anfitrión
            p.start()
            self.addCleanup(p.stop)

    def restart(self):
        """Otro guardián: sin nada en memoria."""
        selfprotect._cgopts.clear()
        selfprotect._cgopts.update(opts=None, told=None, at=None, start=None, file=None)

    def file(self):
        with open(os.path.join(self.d, selfprotect.CG2_BASE), encoding="utf-8") as f:
            return json.load(f)

    def rewrite(self, **kw):
        got = {**self.file(), **kw}
        with open(os.path.join(self.d, selfprotect.CG2_BASE), "w", encoding="utf-8") as f:
            json.dump({k: v for k, v in got.items() if v is not None}, f)

    def run_guardian(self, opts, again=None, fail=False):
        it = iter(opts)
        put = []

        def restore(want):
            put.append(list(want))
            if fail:
                raise OSError(1, "Operation not permitted")
            return want if again is None else again
        out = []
        with mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: next(it)), \
                mock.patch.object(cgroupfs, "restore_options", restore):
            for i in range(len(opts)):
                out += selfprotect.cg_options_findings(now=100.0 + i * selfprotect.CG_MOUNTS_EVERY_S)
        return out, put

    def test_put_back_each_time_they_change(self):
        start = ["nsdelegate", "memory_recursiveprot"]
        got, put = self.run_guardian([start, start, [], start, []])
        self.assertEqual(put, [sorted(start), sorted(start)])
        self.assertEqual([f["sev"] for f in got], ["high", "high"])
        self.assertIn("el guardián de Arx las repuso", got[0]["detail"])

    def test_critical_and_once_if_they_do_not_come_back(self):
        start = ["nsdelegate"]
        got, _put = self.run_guardian([start, [], [], []], fail=True)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("no pudo reponerlas: Operation not permitted", got[0]["detail"])
        selfprotect._cgopts.update(opts=None, told=None, at=None)
        got, _put = self.run_guardian([start, []], again=[])
        self.assertEqual(got[0]["sev"], "crit")

    def test_the_options_of_this_boot_survive_a_restart(self):
        self.run_guardian([["memory_recursiveprot", "nsdelegate"]])
        got = self.file()
        self.assertTrue(tpmseal.state_signed(selfprotect.CG2_SEAL, got))
        got.pop("tpm")
        self.assertEqual(got, {"boot": "arranque-1", "opts": ["memory_recursiveprot", "nsdelegate"]})
        selfprotect._cgopts.update(opts=None, told=None, at=None)    # otro guardián, el mismo arranque
        got, put = self.run_guardian([[]])
        self.assertEqual(put, [["memory_recursiveprot", "nsdelegate"]], "lo primero: repone lo de este arranque")
        selfprotect._cgopts.update(opts=None, told=None, at=None)
        with mock.patch.object(selfprotect, "_boot_id", lambda: "arranque-2"):
            got, put = self.run_guardian([["nsdelegate"]])
        self.assertEqual(put, [], "otro arranque: las de ahora")

    ALL = ["memory_recursiveprot", "nsdelegate"]

    def test_missing_when_arx_starts_is_not_how_it_was(self):
        """La primera mirada se contrasta con lo que systemd puso: lo que falta se repone y se dice, una vez."""
        self.systemd = self.ALL
        got, put = self.run_guardian([[], self.ALL])
        self.assertEqual(put, [self.ALL])
        self.assertEqual([(f["sev"], f["fp_key"]) for f in got], [("high", "self_tamper|cgoptions_start")])
        self.assertIn("cuando arrancó Arx", got[0]["detail"])
        self.assertIn("/etc/fstab", got[0]["why"])
        self.assertNotIn("start", self.file())
        self.restart()                                              # más tarde, otra vez: ya es un cambio
        got, put = self.run_guardian([[]])
        self.assertEqual((put, got[0]["fp_key"]), ([self.ALL], "self_tamper|cgoptions"))

    def test_the_gate_saw_it_first(self):
        """El gate apunta la base esperada y lo que había; lo dice y lo repone el guardián."""
        self.systemd = self.ALL
        self.assertEqual(selfprotect._cg2_base(["nsdelegate"]), self.ALL)
        self.assertEqual(self.file()["start"], ["nsdelegate"])
        self.restart()
        got, put = self.run_guardian([["nsdelegate"]])
        self.assertEqual((put, [f["fp_key"] for f in got]), ([self.ALL], ["self_tamper|cgoptions_start"]))

    def test_missing_at_the_start_and_it_cannot_be_put_back(self):
        self.systemd = self.ALL
        got, _put = self.run_guardian([[], []], fail=True)
        self.assertEqual([(f["sev"], f["fp_key"]) for f in got], [("crit", "self_tamper|cgoptions_start")])

    def test_more_than_systemd_sets_is_kept(self):
        self.systemd = ["nsdelegate"]
        got, put = self.run_guardian([["nsdelegate", "favordynmods"], ["nsdelegate"]])
        self.assertEqual(put, [["favordynmods", "nsdelegate"]])
        self.assertEqual([f["fp_key"] for f in got], ["self_tamper|cgoptions"])

    def test_a_read_only_superblock_is_never_the_base(self):
        got, put = self.run_guardian([["ro", "nsdelegate"], ["nsdelegate"], ["nsdelegate", "ro"]])
        self.assertEqual(put, [["nsdelegate"]] * 2)
        self.assertEqual([f["fp_key"] for f in got], ["self_tamper|cgoptions_start", "self_tamper|cgoptions"])
        self.assertIn("en solo lectura, también para systemd", got[1]["detail"])

    def test_the_file_is_written_again_from_memory(self):
        self.run_guardian([self.ALL])
        good = self.file()
        for spoil in (lambda: self.rewrite(opts=[]), lambda: self.rewrite(boot="otro"),
                      lambda: os.unlink(os.path.join(self.d, selfprotect.CG2_BASE)),
                      lambda: open(os.path.join(self.d, selfprotect.CG2_BASE), "w").close()):
            spoil()
            selfprotect._cgopts["at"] = None
            got, put = self.run_guardian([self.ALL, self.ALL])
            self.assertEqual((put, [f["fp_key"] for f in got]), ([], ["self_tamper|cgbase"]))
            self.assertEqual(self.file(), good)
        self.rewrite(tpm=None)                                      # lo mismo sin su sello: se sella, sin decirlo
        selfprotect._cgopts["at"] = None
        self.assertEqual(self.run_guardian([self.ALL]), ([], []))
        self.assertEqual(self.file(), good)

    def gone(self):
        os.unlink(os.path.join(self.d, selfprotect.CG2_BASE))

    def test_missing_when_the_guardian_comes_back(self):
        """Estaba apuntado en este arranque y ya no está: se apunta otra vez y se dice, una."""
        self.assertEqual(self.run_guardian([self.ALL]), ([], []), "el primero de todos: nada que decir")
        self.gone()
        self.restart()
        got, _put = self.run_guardian([["nsdelegate"], ["nsdelegate"]])
        self.assertEqual([f["fp_key"] for f in got], ["self_tamper|cgbase"])
        self.assertTrue(tpmseal.state_signed(selfprotect.CG2_SEAL, self.file()))
        self.restart()
        self.assertEqual(self.run_guardian([["nsdelegate"]])[0], [])

    def test_missing_when_the_gate_comes_back(self):
        """El gate no lo vuelve a apuntar en silencio: queda para el guardián, que lo dice."""
        self.run_guardian([self.ALL])
        self.gone()
        self.restart()
        self.assertEqual(selfprotect._cg2_base(["nsdelegate"]), ["nsdelegate"])
        self.assertFalse(os.path.exists(os.path.join(self.d, selfprotect.CG2_BASE)))
        self.restart()
        self.assertEqual([f["fp_key"] for f in self.run_guardian([["nsdelegate"]])[0]], ["self_tamper|cgbase"])

    def test_missing_without_the_note_of_its_boot(self):
        self.run_guardian([self.ALL])
        self.gone()
        os.unlink(os.path.join(self.state, selfprotect.CG2_BOOT))
        self.restart()
        self.assertEqual([f["fp_key"] for f in self.run_guardian([self.ALL])[0]], ["self_tamper|cgbase"])

    def test_the_machine_starts_again(self):
        """Otro arranque: /run vacío y la llave de antes. Es lo normal; y en ese arranque vuelve a contar."""
        self.run_guardian([self.ALL])
        self.gone()
        self.restart()
        with mock.patch.object(selfprotect, "_boot_id", lambda: "arranque-2"):
            self.assertEqual(self.run_guardian([self.ALL]), ([], []))
            self.assertEqual(self.file()["boot"], "arranque-2")
            self.gone()
            self.restart()
            self.assertEqual([f["fp_key"] for f in self.run_guardian([self.ALL])[0]], ["self_tamper|cgbase"])

    def test_wsl_starts_again_with_the_same_boot_id(self):
        self.run_guardian([self.ALL])
        self.gone()
        self.restart()
        with mock.patch.object(selfprotect, "_wsl", lambda: True):
            self.assertEqual(self.run_guardian([self.ALL]), ([], []))
        self.assertEqual(self.file()["opts"], self.ALL)

    def test_said_once_if_it_cannot_be_written(self):
        self.run_guardian([self.ALL])
        self.rewrite(opts=[])
        selfprotect._cgopts["at"] = None
        with mock.patch.object(selfprotect.config, "write_json", side_effect=OSError(28, "No space left on device")):
            got, _put = self.run_guardian([self.ALL] * 3)
        self.assertEqual(len(got), 1)
        self.assertIn("no pudo volver a escribirlo", got[0]["detail"])

    def test_never_written_is_not_deleted(self):
        with mock.patch.object(selfprotect.config, "write_json", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(self.run_guardian([self.ALL] * 3)[0], [])
        selfprotect._cgopts["at"] = None
        self.assertEqual(self.run_guardian([self.ALL])[0], [], "cuando cabe, se escribe sin decir nada")
        self.assertEqual(self.file()["opts"], self.ALL)

    def test_a_file_without_its_seal_is_not_believed(self):
        """Reescrito con el guardián parado: la base es la esperada, y se dice."""
        self.systemd = self.ALL
        self.run_guardian([self.ALL])
        self.rewrite(opts=[])
        self.restart()
        got, put = self.run_guardian([[]])
        self.assertEqual(put, [self.ALL])
        self.assertEqual([f["fp_key"] for f in got], ["self_tamper|cgbase", "self_tamper|cgoptions_start"])
        self.assertTrue(tpmseal.state_signed(selfprotect.CG2_SEAL, self.file()))

    def test_one_from_a_version_without_seal(self):
        """Tras actualizar en el mismo arranque: se apunta de nuevo, sellado, sin decir nada."""
        os.makedirs(self.d, exist_ok=True)
        with open(os.path.join(self.d, selfprotect.CG2_BASE), "w", encoding="utf-8") as f:
            json.dump({"boot": "arranque-1", "opts": ["nsdelegate"]}, f)
        with mock.patch.object(selfprotect, "CG2_SEAL", "arx-cg2-sin-estrenar"):
            self.assertEqual(self.run_guardian([self.ALL])[0], [])
            self.assertTrue(tpmseal.state_signed(selfprotect.CG2_SEAL, self.file()))
        self.assertEqual(self.file()["opts"], self.ALL)

    def test_every_so_often_and_only_as_root(self):
        n = []
        with mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: n.append(1) or ["nsdelegate"]):
            selfprotect.cg_options_findings(now=100.0)
            selfprotect.cg_options_findings(now=100.0 + selfprotect.CG_MOUNTS_EVERY_S - 1)
            self.assertEqual(len(n), 1)
            with mock.patch.object(selfprotect.os, "geteuid", lambda: 1000, create=True):
                self.assertEqual(selfprotect.cg_options_findings(now=1e6), [])
        self.assertEqual(len(n), 1)

    def test_no_cgroup2_nothing(self):
        got, put = self.run_guardian([None, None])
        self.assertEqual((got, put), ([], []))

    def test_the_gate_only_looks_at_its_mounts(self):
        k = selfprotect.Keeper({})
        st: dict = {}
        m = {"at": 0, "action": "self_cgroup_mount", "who": "gate", "mount": "/sys/fs/cgroup/x", "restored": True}
        with mock.patch.object(pkgdb, "NO_PROCESSES", True), \
                mock.patch.object(selfprotect, "cg_mounts_watch", lambda who, pid=None, now=None: [m]), \
                mock.patch.object(cgroupfs, "cgroup2_options", side_effect=AssertionError("el gate no mira opciones")):
            k._cg_watch(st, now=100.0)
            k._cg_watch(st, now=101.0)
        self.assertEqual([e for e in k.events if e["action"] == "self_cgroup_mount"], [m])
        with mock.patch.object(pkgdb, "NO_PROCESSES", False), \
                mock.patch.object(selfprotect, "cg_mounts_watch", side_effect=AssertionError("fuera del gate")):
            k._cg_watch({}, now=1e6)


class WhatSystemdSets(unittest.TestCase):
    """_cg2_expected: lo que systemd puso al montar cgroup2, según su versión y el núcleo; nada donde no se puede decir."""

    KERNEL = {"nsdelegate", "favordynmods", "memory_localevents", "memory_recursiveprot", "memory_hugetlb_accounting"}

    def test_by_version_and_kernel(self):
        two = ["nsdelegate", "memory_recursiveprot"]
        for version, want in ((None, []), (234, []), (239, two[:1]), (246, two[:1]), (247, two), (249, two), (252, two),
                              (255, two), (257, two), (258, two), (259, [*two, "memory_hugetlb_accounting"])):
            self.assertEqual(cgroupfs.systemd_options(version, self.KERNEL), want, version)
        self.assertEqual(cgroupfs.systemd_options(259, {"nsdelegate"}), ["nsdelegate"], "el núcleo no las admite")

    def test_what_the_kernel_admits(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "features")
        with open(p, "w") as f:
            f.write("nsdelegate\nmemory_hugetlb_accounting\n")
        self.assertEqual(cgroupfs.cgroup2_supported(p, "4.18.0-553.el8"), {"nsdelegate", "memory_hugetlb_accounting"})
        self.assertEqual(cgroupfs.cgroup2_supported(p, "6.12.0"),
                         {"nsdelegate", "memory_hugetlb_accounting", "memory_recursiveprot"})
        self.assertEqual(cgroupfs.cgroup2_supported(p + "x", "5.4.0"), {"nsdelegate"})
        self.assertEqual(cgroupfs.cgroup2_supported(p + "x", "raro"), set())

    def expected(self, version="257.13-1~deb13u1", mounts=None, host=True, wsl=False, comm="systemd\n", booted=True):
        from arx import sdbus
        real = open

        def fake(path, *a, **k):
            return io.StringIO(comm) if path == "/proc/1/comm" else real(path, *a, **k)
        with mock.patch.object(cgroupfs, "cgroup2_mounts", lambda p: {"/sys/fs/cgroup": False} if mounts is None else mounts), \
                mock.patch.object(cgroupfs, "cgroup2_supported", lambda: self.KERNEL), \
                mock.patch.object(selfprotect, "_host_pid1", lambda: host), \
                mock.patch.object(selfprotect, "_wsl", lambda: wsl), \
                mock.patch.object(selfprotect, "_pid1_as_booted", lambda: booted), \
                mock.patch.object(sdbus, "manager_property", lambda name: version), \
                mock.patch("arx.modules.execcaps.systemd_version", lambda: 249), \
                mock.patch("builtins.open", fake):
            return selfprotect._cg2_expected()

    def test_on_the_host(self):
        two = ["nsdelegate", "memory_recursiveprot"]
        self.assertEqual(self.expected(), two)
        self.assertEqual(self.expected(version="252-55.el9_7"), two)
        self.assertEqual(self.expected(version=None), two, "sin respuesta de systemd, la versión instalada")
        self.assertEqual(self.expected(version="259.1-1"), [*two, "memory_hugetlb_accounting"])
        # montó otro systemd (el del initrd, o el de antes de actualizarlo en marcha): lo de la 259 no se exige
        self.assertEqual(self.expected(version="259.1-1", booted=False), two)

    def test_where_it_cannot_be_said(self):
        for kw in ({"mounts": {"/sys/fs/cgroup/unified": False}}, {"mounts": {}}, {"host": False}, {"wsl": True},
                   {"comm": "init\n"}):
            self.assertEqual(self.expected(**kw), [], kw)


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


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · el montaje de bpffs del servidor y sus copias en el espacio de montajes de un servicio.

systemd da a un servicio con PrivateNetwork=yes un /sys nuevo y quita antes el heredado, con el bpffs que lleva dentro, en
el espacio de montajes de ese servicio. Lo que se comprueba, sin tocar el núcleo:

  1. bpflsm.sec_umount_program ejecutado de verdad (el intérprete de test_0112_pinroot): la copia que se quita solo ahí
     se deja; el montaje del servidor, uno que se propaga o cualquiera que no se pueda leer, como antes;
  2. bpflsm.bpffs_mount_id: qué montaje es el del servidor;
  3. SecretGuard.hold_mount: lo deja en `pins`, al crear, al adoptar y en el repaso del gate."""
import os

os.environ.setdefault("ARX_LANG", "es")

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_0112_pinroot as pinroot  # noqa: E402
from arx.modules import bpflsm, bpflsm_hist, selfprotect  # noqa: E402

OFF = {**pinroot.OFF, "mnt_sb": 8, "m_mnt": 32, "m_id": 284, "m_group": 288, "m_parent": 16}
MAPS = pinroot.MAPS
SERVER, COPY = 34, 612
ONE = struct.pack("<I", 1)


def u32(n):
    return struct.pack("<I", n)


class ReadsUpTo(pinroot.VM):
    """Las lecturas del núcleo a partir de la número `limit` fallan (-EFAULT)."""
    limit = None
    reads = 0

    def helper(self, n, r):
        if n == bpflsm.HELPER_PROBE_READ_KERNEL and self.limit is not None:
            self.reads += 1
            if self.reads > self.limit:
                return (1 << 64) - 14
        return super().helper(n, r)


class TakingAwayACopyOfTheMount(pinroot._Kernel, unittest.TestCase):
    def umount(self, mnt_id, group=0, parent=True, pid=None, value=SERVER, key=SERVER, off=OFF, limit=None, dev=None,
               mark=bpflsm.PIN_MARK, build=bpflsm.sec_umount_program, **kw):
        tables = self.tables(**kw)
        tables["pins"][bpflsm.file_key(self.DEV, 0)] = u32(value)
        if key is not None:
            tables["pins"][bpflsm.file_key(self.DEV, key, bpflsm.PIN_MOUNT)] = ONE
        base = self.vm(pid or self.OUTSIDER, tables, mark)
        self.v = vm = ReadsUpTo(MAPS, tables, pinroot.KEYS, pid or self.OUTSIDER, deny_mark=mark, task=base.task)
        vm.mem.update(base.mem)
        vm.limit = limit
        ctx, sb, mount, above = 0x1000, 0x4000, 0x20000, 0x30000
        vm.put(ctx, 8, mount + OFF["m_mnt"])
        vm.put(mount + OFF["m_mnt"] + OFF["mnt_sb"], 8, sb)
        vm.put(sb + OFF["s_dev"], 4, self.DEV if dev is None else dev)
        vm.put(mount + OFF["m_id"], 4, mnt_id)
        vm.put(mount + OFF["m_group"], 4, 77)          # el grupo del propio montaje no cuenta: el de su padre
        vm.put(mount + OFF["m_parent"], 8, above if parent else 0)
        vm.put(above + OFF["m_group"], 4, group)
        return vm.run(build(off, MAPS), ctx)

    def test_the_copy_of_a_service_is_left(self):
        self.assertEqual(self.umount(COPY), "allow")
        self.assertEqual(self.umount(COPY, mark=None), "allow")
        self.assertEqual(self.v.tables.get("tries", {}), {}, "y no se apunta nada")

    def test_the_mount_of_the_server_stays(self):
        self.assertEqual(self.umount(SERVER), "deny")
        self.assertEqual(self.umount(SERVER, mark=None), "deny")
        self.assertIn(bpflsm.try_key(self.OUTSIDER, bpflsm.PIN_MARK), self.v.tables["tries"])

    def test_a_copy_whose_removal_goes_further_stays(self):
        self.assertEqual(self.umount(COPY, group=5), "deny", "su padre propaga lo que se quita")
        self.assertEqual(self.umount(COPY, parent=False), "deny", "sin padre que mirar")

    def test_without_knowing_which_one_is_the_server_s_all_stay(self):
        for value, key in ((1, None), (1, 1), (SERVER, None), (SERVER, 35), (COPY + 1, SERVER)):
            want = "allow" if (value, key) == (1, 1) else "deny"
            self.assertEqual(self.umount(COPY, value=value, key=key), want, (value, key))

    def test_what_cannot_be_read_stays(self):
        self.assertEqual(self.umount(COPY, limit=99), "allow")
        total = self.v.reads
        self.assertEqual(total, 3 + self.reads_before(), "mnt_id, el padre y su grupo")
        for n in range(self.reads_before(), total):
            self.assertEqual(self.umount(COPY, limit=n), "deny", n)

    def reads_before(self):
        """Las lecturas que hace el programa antes de mirar qué montaje es: las del que no lo mira, sin quién lo pide."""
        self.umount(COPY, limit=99, dev=self.DEV + 1)
        return self.v.reads

    def test_a_kernel_without_those_fields_is_as_before(self):
        for gone in ("m_mnt", "m_id", "m_group", "m_parent"):
            off = {**OFF, gone: None}
            self.assertEqual(self.umount(COPY, off=off), "deny", gone)
            self.assertEqual(self.umount(COPY, off={k: v for k, v in OFF.items() if k != gone}), "deny", gone)
            self.assertEqual(self.umount(COPY, off=off, pid=self.GATE), "allow", gone)

    def test_the_gate_vacant_or_another_filesystem(self):
        self.assertEqual(self.umount(SERVER, pid=self.GATE), "allow")
        self.assertEqual(self.umount(SERVER, vacant=True), "allow")
        self.assertEqual(self.umount(SERVER, dev=self.DEV + 1), "allow", "otro sistema de ficheros")

    def test_the_one_of_before_does_not_tell_them_apart(self):
        old = bpflsm_hist.OLD_BUILDS["l_umount"][0]
        self.assertEqual(self.umount(COPY, build=old), "deny")
        self.assertEqual(self.umount(SERVER, build=old), "deny", "con el valor nuevo sigue guardando")
        self.assertEqual(self.umount(SERVER, build=old, pid=self.GATE), "allow")


class TheFieldsInTheKernel(unittest.TestCase):
    class Btf:
        KIND_FUNC, types = 12, [(0, 0, 0, 0, 0, 0)] * 6        # (nombre, clase, cuántos, tamaño, dónde, kind_flag)

        def __init__(self, missing=()):
            self.missing = missing

        def find(self, kind, name):
            return 5

        def member(self, s, f):
            return None if (s, f) in self.missing else 8

    def test_without_one_the_set_goes_on(self):
        got = bpflsm.sec_offsets(self.Btf())
        self.assertEqual([got[k] for k in ("m_mnt", "m_id", "m_group", "m_parent")], [8] * 4)
        for field, name in (("mnt", "m_mnt"), ("mnt_id", "m_id"), ("mnt_group_id", "m_group"), ("mnt_parent", "m_parent")):
            got = bpflsm.sec_offsets(self.Btf({("mount", field)}))
            self.assertIsNotNone(got, field)
            self.assertIsNone(got[name])


class WhichMountIsTheServers(unittest.TestCase):
    ROOT = "/sys/fs/bpf"
    DEV = os.makedev(0, 32)
    SYS = "24 30 0:22 / /sys rw,nosuid shared:7 - sysfs sysfs rw"
    BPF = "34 24 0:32 / /sys/fs/bpf rw,nosuid shared:11 - bpf bpf rw,mode=700"

    def read(self, *lines, root=ROOT):
        with tempfile.NamedTemporaryFile("w", suffix=".mountinfo", newline="\n") as f:
            f.write("".join(x + "\n" for x in lines))
            f.flush()
            return bpflsm.bpffs_mount_id(root, self.DEV, f.name)

    def test_it_is_the_one_in_that_place(self):
        self.assertEqual(self.read(self.SYS, self.BPF), 34)
        self.assertEqual(self.read(self.SYS, self.BPF, root=self.ROOT + "/"), 34)
        self.assertEqual(self.read(self.BPF, "50 30 0:32 / /run/otro rw - bpf bpf rw"), 34, "el mismo, en otro sitio")
        self.assertEqual(self.read(self.BPF, "51 34 0:40 / /sys/fs/bpf rw - bpf bpf rw"), 34, "otro bpffs")
        self.assertEqual(self.read("35 24 0:32 / /srv/mi\\040bpf rw - bpf bpf rw", root="/srv/mi bpf"), 35)

    def test_when_it_is_not_clear(self):
        unknown = bpflsm.MOUNT_UNKNOWN
        self.assertEqual(self.read(self.SYS), unknown)
        self.assertEqual(self.read(self.BPF, self.BPF.replace("34 24", "60 34", 1)), unknown, "dos en el mismo sitio")
        self.assertEqual(self.read(self.BPF.replace("- bpf", "- tmpfs")), unknown)
        self.assertEqual(self.read("", "34", "34 24 0:32", " - bpf bpf"), unknown)
        self.assertIsNone(bpflsm.bpffs_mount_id(self.ROOT, self.DEV, "/no/esta/mountinfo"))


class TheSetKnowsItsMount(unittest.TestCase):
    DEV = os.makedev(0, 32)
    KDEV = 32
    WHOLE = bpflsm.file_key(KDEV, 0)

    def mine(self, mid):
        return bpflsm.file_key(self.KDEV, mid, bpflsm.PIN_MOUNT)

    def hold(self, pins, mid, fails=None, gone=False):
        self.pins, self.done = dict(pins), []

        def update(fd, key, value, flags=0):
            self.done.append(("put", key, value))
            if fails == len(self.done):
                raise bpflsm.BpfError("no")
            self.pins[key] = value

        def delete(fd, key):
            self.done.append(("del", key))
            return self.pins.pop(key, None) is not None
        guard = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-9", {"pins": 5}, {}, True)
        stat = mock.Mock(side_effect=OSError(2, "ENOENT")) if gone else (lambda p: mock.Mock(st_dev=self.DEV))
        with mock.patch.object(bpflsm.os, "stat", stat), \
                mock.patch.object(bpflsm, "kernel_dev", lambda d: self.KDEV), \
                mock.patch.object(bpflsm, "bpffs_mount_id", lambda root, dev, mi: mid), \
                mock.patch.object(bpflsm, "map_items", lambda fd, k, v, n: dict(self.pins)), \
                mock.patch.object(bpflsm, "map_update", update), mock.patch.object(bpflsm, "map_delete", delete):
            return guard.hold_mount()

    def test_the_first_time(self):
        self.assertEqual(self.hold({self.WHOLE: ONE}, SERVER), SERVER)
        self.assertEqual(self.pins, {self.WHOLE: u32(SERVER), self.mine(SERVER): ONE})

    def test_already_there_nothing_is_written(self):
        self.assertEqual(self.hold({self.WHOLE: u32(SERVER), self.mine(SERVER): ONE}, SERVER), SERVER)
        self.assertEqual(self.done, [])

    def test_mounted_again_the_new_one_goes_in_before_the_old_goes_out(self):
        before = {self.WHOLE: u32(SERVER), self.mine(SERVER): ONE}
        self.assertEqual(self.hold(before, 90), 90)
        self.assertEqual(self.done, [("put", self.mine(90), ONE), ("put", self.WHOLE, u32(90)), ("del", self.mine(SERVER))])
        for step in (1, 2):
            self.assertIsNone(self.hold(before, 90, fails=step))
            self.assertEqual(self.pins[self.WHOLE], u32(SERVER))
            self.assertIn(self.mine(SERVER), self.pins, "lo que falle deja lo que había")

    def test_when_it_cannot_be_read_what_it_says_stays(self):
        before = {self.WHOLE: u32(SERVER), self.mine(SERVER): ONE}
        self.assertIsNone(self.hold(before, None))
        self.assertEqual((self.pins, self.done), (before, []))

    def test_when_it_is_not_known_all_the_copies_stay(self):
        self.hold({self.WHOLE: u32(SERVER), self.mine(SERVER): ONE}, bpflsm.MOUNT_UNKNOWN)
        self.assertEqual(self.pins, {self.WHOLE: u32(bpflsm.MOUNT_UNKNOWN)})

    def test_the_other_keys_are_not_touched(self):
        other = bpflsm.file_key(self.KDEV, 1234)
        self.hold({self.WHOLE: ONE, other: ONE}, SERVER)
        self.assertEqual(self.pins[other], ONE)

    def test_another_bpffs_in_that_place_changes_nothing(self):
        self.assertIsNone(self.hold({bpflsm.file_key(7, 0): u32(SERVER)}, 90))
        self.assertIsNone(self.hold({self.WHOLE: u32(SERVER)}, 90, gone=True))
        self.assertEqual(self.done, [])
        self.assertIsNone(bpflsm.SecretGuard(None, {"pins": 5}, {}, True).hold_mount(), "sin fijar")
        self.assertIsNone(bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-9", {}, {}, True).hold_mount(), "sin ese mapa")

    def test_the_gate_looks_at_it_in_its_round(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.sec = __import__("threading").Lock(), [], mock.Mock(ids={"who": 11})
        for clock in (1000.0, 1010.0, 1001.0 + selfprotect.SIGHT_EVERY_S):
            with mock.patch.object(selfprotect.time, "monotonic", lambda: clock), \
                    mock.patch.object(bpflsm, "pin_root_covered", lambda root=None: False), \
                    mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: True), \
                    mock.patch.object(selfprotect, "sets_out_of_sight", lambda own_ids=(), tries=4: []):
                k._sight_check()
        self.assertEqual(k.sec.hold_mount.call_count, 2)


if __name__ == "__main__":
    unittest.main()

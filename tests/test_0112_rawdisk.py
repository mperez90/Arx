"""0.1.2 · rawdisk: abrir un disco entero en crudo. Qué contesta el programa, de qué dispositivos se trata, quién los abre en
este servidor y se apunta en la primera semana, y lo que ve la persona.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from test_0112_coreguard import BOXES, EXE_INODE, FILE, MM, NOW, OFF, O, S, TOOLS, Sec, WhereItRuns, u32, u64  # noqa: E402

from arx import kinds  # noqa: E402
from arx.modules import attack, baseline, bpflsm, guard, intrusion, kshield, rawdisk, selfprotect, tpmusers  # noqa: E402
from arx.modules import coreguard as cg  # noqa: E402

BLK, CHR, REG, DIR = 0o060000, 0o020000, 0o100000, 0o040000
RULE, LEARN, DISK = S | O | TOOLS, cg.LEARN, cg.DISK
ALLOWED = (0, {})


def dev(major, minor):
    return major << 20 | minor


SDA, SG0 = dev(8, 0), dev(21, 0)


class TheProgram(WhereItRuns):
    program = staticmethod(cg.swap_program)
    NODES = {SDA: DISK, dev(8, 3): cg.SWAP, SG0 | rawdisk.CHAR: DISK, dev(8, 9): 1}

    def open(self, kind=BLK, number=SDA, mode=1, rule=RULE, where=None, **k):
        return self.ask(FILE, flags={DISK: rule, cg.SWAP: RULE}, file=(mode, kind, 0, number), swaps=self.NODES,
                        more=[*self.around(**(where or {})), *k.pop("more", ())], **k)

    def denied(self, code=DISK):
        return -1, {cg.CORE_MARK: code}

    def told(self):
        return 0, {cg.CORE_MARK: DISK | cg.WIDE}

    def test_each_way_of_opening_it(self):
        for session in (True, False):
            for mode in (0, 1, 2, 3):                       # 0: solo para hablarle con ioctl
                self.assertEqual(self.open(mode=mode, session=session), self.denied(), mode)
                self.assertEqual(self.open(CHR, SG0, mode, session=session), self.denied(), mode)
                self.assertEqual(self.open(number=dev(8, 3), mode=mode, session=session),
                                 self.denied(cg.SWAP) if mode & 1 else ALLOWED, "el swap, al leerlo")

    def test_what_is_not_one_of_them(self):
        for kind, number in ((CHR, SDA), (BLK, SG0), (BLK, dev(8, 1)), (REG, SDA), (DIR, SDA), (0o010000, SDA), (BLK, dev(8, 9))):
            self.assertEqual(self.open(kind, number, session=True), ALLOWED, (oct(kind), number))

    def test_the_first_week(self):
        for session in (True, False):
            for rule in (RULE | LEARN, S | O | LEARN, RULE | LEARN | BOXES):
                self.assertEqual(self.open(rule=rule, session=session), self.told())
            self.assertEqual(self.open(rule=RULE | LEARN, session=session, exe=(DISK,)), ALLOWED, "ni se dice")
            self.assertEqual(self.open(rule=RULE | LEARN, session=session, until=NOW + 1), self.told(), "con una ventana, igual")
        self.assertEqual(self.open(rule=RULE | LEARN, where={"ns": 1}), self.told())
        self.assertEqual(self.open(number=dev(8, 3), rule=RULE | LEARN), self.denied(cg.SWAP), "del swap no se aprende")

    def test_the_programs_that_may(self):
        for session in (True, False):
            self.assertEqual(self.open(session=session, exe=(DISK,)), ALLOWED)
            self.assertEqual(self.open(session=session, exe=(cg.SWAP, cg.SERVICE)), self.denied())
        self.assertEqual(self.open(exe=(DISK + cg.SERVICE,)), ALLOWED)
        self.assertEqual(self.open(exe=(DISK + cg.SERVICE,), session=True), self.denied(), "lo aceptado, solo en un servicio")
        self.assertEqual(self.open(number=dev(8, 3), exe=(cg.SWAP + cg.SERVICE,)), ALLOWED)
        self.assertEqual(self.open(number=dev(8, 3), exe=(cg.SWAP + cg.SERVICE,), session=True), self.denied(cg.SWAP))

    def test_arx_a_window_and_pid_1(self):
        for k in ({"role": bpflsm.ROLE_GATE}, {"role": bpflsm.ROLE_GUARD}, {"vacant": True}):
            self.assertEqual(self.open(**k), ALLOWED, k)
        for k in ({"until": NOW + 1}, {"mine": NOW + 1}, {"mine": NOW + 1, "session": True}):
            self.assertEqual(self.open(**k), self.told(), "se abre, y queda apuntado quién fue")
        for k in ({"pid": 1}, {"pid": 1, "call": (224, 0, 0)}, {"where": {"unit": b"arx.service", "top": b"arx.slice"}}):
            self.assertEqual(self.open(**k), self.denied(), k)

    def test_a_container(self):
        for where in ({"ns": 1}, {"root": self.ELSEWHERE}):
            self.assertEqual(self.open(where=where, rule=RULE | BOXES), self.told())
            for exe in ((), (DISK,)):
                self.assertEqual(self.open(where=where, exe=exe), self.denied(), "el ejecutable de un contenedor no es el de aquí")
        self.assertEqual(self.open(rule=RULE | BOXES), self.denied())

    def test_who_it_was(self):
        exe, box = 77 << cg.INO_SHIFT, cg.IN_BOX | 4242 << cg.INO_SHIFT
        for k, want in (({}, exe), ({"session": True}, exe | cg.IN_SESSION), ({"where": {"ns": 1}}, box),
                        ({"rule": RULE | LEARN}, exe | cg.WIDE), ({"rule": RULE | LEARN, "session": True},
                                                                 exe | cg.WIDE | cg.IN_SESSION),
                        ({"rule": RULE | LEARN, "where": {"ns": 1}}, box | cg.WIDE),
                        ({"rule": RULE | BOXES, "where": {"ns": 1}}, box | cg.WIDE)):
            self.open(**k)
            self.assertEqual(self.full, DISK | want, k)
        self.open(number=dev(8, 3), session=True)
        self.assertEqual(self.full, cg.SWAP | exe | cg.IN_SESSION)
        big = (EXE_INODE + OFF["i_ino"], u64(0xF00000000 | 0x80000005))         # caben los 31 bits de abajo
        self.open(more=[big])
        self.assertEqual(self.full, DISK | 5 << cg.INO_SHIFT)
        for gone in ((MM + OFF["exe_file"], u64(0)), (cg_task("mm"), u64(0))):
            self.assertEqual(self.open(more=[gone]), self.denied())
            self.assertEqual(self.full, DISK, "sin ejecutable")

    def test_where_a_field_is_missing(self):
        for gone in ("mm", "exe_file"):
            self.assertEqual(self.open(off={**OFF, gone: None}), self.denied())
            self.assertEqual(self.full, DISK)
        for gone in cg.WHERE:                               # sin saber dónde corre, como lo que no es de un contenedor
            self.assertEqual(self.open(off={**OFF, gone: None}, exe=(DISK,), where={"ns": 1}), ALLOWED, gone)
            self.assertEqual(self.open(off={**OFF, gone: None}, where={"ns": 1}), self.denied(), gone)
        self.assertEqual(self.open(off={**OFF, "loginuid": None}, session=True), self.denied())
        self.assertEqual(self.full, DISK | 77 << cg.INO_SHIFT)


def cg_task(field):
    from _bpfvm import TASK
    return TASK + OFF[field]


# ── de qué dispositivos se trata ─────────────────────────────────────────────
class Tree(unittest.TestCase):
    """Un /sys y un /dev de mentira."""

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.sys, self.numbers = f"{self.dir}/sys", {}
        for d in ("dev/block", "block", "class/nvme", "class/nvme-generic", "fs/btrfs"):
            os.makedirs(f"{self.sys}/{d}")
        real = rawdisk.kguard._rdev
        for p in (mock.patch.object(rawdisk.kguard, "_rdev", lambda path: self.numbers.get(path) or real(path)),):
            p.start()
            self.addCleanup(p.stop)
        self.disks = rawdisk.Disks(self.sys)

    def put(self, path, text=""):
        os.makedirs(os.path.dirname(f"{self.sys}/{path}"), exist_ok=True)
        with open(f"{self.sys}/{path}", "w") as f:
            f.write(text)

    def disk(self, name, number, uuid=None, over=(), parts=()):
        """Un disco (o un dm), los que hay debajo y sus particiones [(nombre, número)]."""
        base = f"block/{name}"
        for d in ("slaves", "holders"):
            os.makedirs(f"{self.sys}/{base}/{d}")
        self.node(name, number, base)
        if uuid is not None:
            self.put(f"{base}/dm/uuid", uuid + "\n")
        for below in over:
            os.symlink(f"{self.sys}/{self.at[below]}", f"{self.sys}/{base}/slaves/{below}")
            os.symlink(f"{self.sys}/{base}", f"{self.sys}/{self.at[below]}/holders/{name}")
        for part, n in parts:
            self.put(f"{base}/{part}/partition", "1\n")
            os.makedirs(f"{self.sys}/{base}/{part}/holders")
            self.node(part, n, f"{base}/{part}")

    at: dict = {}

    def node(self, name, number, base):
        self.at = {**self.at, name: base}
        self.put(f"{base}/dev", "%d:%d\n" % number)
        self.numbers[f"/dev/{name}"] = number
        os.symlink(f"{self.sys}/{base}", f"{self.sys}/dev/block/%d:%d" % number)

    def names(self, *seeds, of="same"):
        below = self.disks.below([self.numbers[f"/dev/{s}"] for s in seeds])
        got = below if of == "below" else self.disks.same(below)
        back = {n: p.removeprefix("/dev/") for p, n in self.numbers.items()}
        return sorted(back[d] for d in got)


class WhichOnes(Tree):
    def test_a_partition(self):
        self.disk("sda", (8, 0), parts=(("sda1", (8, 1)), ("sda2", (8, 2))))
        self.assertEqual(self.names("sda2"), ["sda", "sda2"])
        self.assertEqual(self.names("sda"), ["sda"])

    def test_lvm(self):
        self.disk("sda", (8, 0), parts=(("sda3", (8, 3)),))
        for i, (name, uuid) in enumerate((("root", "LVM-aaa"), ("datos", "LVM-bbb"))):
            self.disk(name, (253, i), uuid, over=("sda3",))
        self.assertEqual(self.names("root"), ["root", "sda", "sda3"], "los otros volúmenes, no")

    def test_a_snapshot(self):
        self.disk("sda", (8, 0))
        self.disk("root-real", (253, 0), "LVM-aaa-real", over=("sda",))
        self.disk("cow", (253, 1), "LVM-ccc-cow", over=("sda",))
        self.disk("root", (253, 2), "LVM-aaa", over=("root-real",))
        self.disk("foto", (253, 3), "LVM-ddd", over=("root-real", "cow"))
        self.assertEqual(self.names("root"), ["foto", "root", "root-real", "sda"])

    def test_a_thin_pool(self):
        self.disk("sda", (8, 0))
        self.disk("tdata", (253, 0), "LVM-p_tdata", over=("sda",))
        self.disk("pool", (253, 1), "LVM-p-tpool", over=("tdata",))
        self.disk("root", (253, 2), "LVM-aaa", over=("pool",))
        self.disk("otro", (253, 3), "LVM-bbb", over=("pool",))
        self.assertEqual(self.names("root"), ["pool", "root", "sda", "tdata"])

    def test_encrypted(self):
        self.disk("sda", (8, 0), parts=(("sda3", (8, 3)),))
        self.disk("luks", (253, 0), "CRYPT-LUKS2-aaa", over=("sda3",))
        self.disk("root", (253, 1), "LVM-aaa", over=("luks",))
        self.disk("vm", (253, 2), "LVM-bbb", over=("luks",))
        self.disk("dentro", (253, 3), "CRYPT-PLAIN-x", over=("root",))
        self.assertEqual(self.names("root"), ["luks", "root"], "debajo está cifrado, y lo de encima es otra cosa")
        self.assertEqual(self.names("luks"), ["luks"])

    def test_a_raid_and_multipath(self):
        for i, name in enumerate(("sda", "sdb")):
            self.disk(name, (8, 16 * i), parts=((f"{name}1", (8, 16 * i + 1)),))
        self.disk("md0", (9, 0), over=("sda1", "sdb1"))
        self.disk("lv", (253, 9), "LVM-x", over=("md0",))
        self.assertEqual(self.names("md0"), ["md0", "sda", "sda1", "sdb", "sdb1"])
        self.disk("sdc", (8, 32))
        self.disk("mp", (253, 0), "mpath-360", over=("sdc",))
        self.disk("mp1", (253, 1), "part1-mpath-360", over=("mp",))
        self.disk("mp2", (253, 2), "part2-mpath-360", over=("mp",))
        self.assertEqual(self.names("mp2"), ["mp", "mp2", "sdc"])
        self.assertEqual(self.names("sdc"), ["mp", "sdc"], "el mismo disco por otro nombre")
        self.disk("alias", (253, 5), "", over=("sdc",))
        self.assertEqual(self.names("sdc"), ["alias", "mp", "sdc"])

    def test_a_loop_over_one_of_them(self):
        self.disk("sda", (8, 0), parts=(("sda1", (8, 1)),))
        for i, behind in enumerate(("/dev/sda", "/var/lib/x.img", "/dev/sdz", "")):
            self.disk(f"loop{i}", (7, i), parts=((f"loop{i}p1", (259, i)),))
            self.put(f"block/loop{i}/loop/backing_file", behind + "\n")
        self.assertEqual(self.names("sda1"), ["loop0", "loop0p1", "sda", "sda1"])

    def test_what_a_disk_is_made_of(self):
        self.disk("sda", (8, 0), parts=(("sda1", (8, 1)),))
        self.disk("nbd0", (43, 0), parts=(("nbd0p1", (43, 1)),))
        for i, behind in enumerate(("/dev/sda1", "/srv/a disk.img", "/dev/shm/x.img", "/srv/gone.img (deleted)", "/dev/loop1")):
            self.disk(f"loop{i}", (7, i), parts=((f"loop{i}p1", (259, i)),))
            self.put(f"block/loop{i}/loop/backing_file", behind + "\n")
        self.disk("dm-0", (253, 0), "CRYPT-LUKS2-x", over=("loop1",))
        self.disk("dm-1", (253, 1), "LVM-x", over=("sda", "dm-0"))
        self.disk("dm-2", (253, 2), "CRYPT-LUKS2-y", over=("sda",))
        held = lambda *names: self.disks.held([self.numbers[f"/dev/{n}"] for n in names])  # noqa: E731
        for name, want in (("sda1", ""), ("loop0p1", ""), ("dm-2", ""), ("loop1p1", "/srv/a disk.img"),
                           ("loop2", "/dev/shm/x.img"), ("loop3", "/srv/gone.img (deleted)"), ("loop4", "/srv/a disk.img"),
                           ("dm-0", "/srv/a disk.img"), ("dm-1", "/srv/a disk.img"), ("nbd0p1", "/dev/nbd0")):
            self.assertEqual(held(name), want, name)
        self.assertEqual(held("sda", "loop2"), "/dev/shm/x.img")
        self.assertEqual(held(), "")
        self.assertEqual(self.disks.held([(99, 1)]), "")

    def test_the_devices_of_one_file_system(self):
        from arx import cgroupfs
        from arx.modules import fusefence
        for i, name in enumerate(("sda", "sdb", "sdc", "sdd")):
            self.numbers[f"/dev/{name}"] = (8, 16 * i)
        for d in ("one/devices/sda", "one/devices/sdb", "two/devices/sdc"):
            os.makedirs(f"{self.sys}/fs/btrfs/{d}")
        for number, magic, source, want in (
                (os.makedev(8, 1), 0xEF53, "", [(8, 1)]), (os.makedev(0, 40), 0x01021994, "tmpfs", []),
                (os.makedev(0, 40), rawdisk.BTRFS_MAGIC, "/dev/sdb", [(8, 0), (8, 16)]),
                (os.makedev(0, 40), rawdisk.BTRFS_MAGIC, "/dev/sdc", [(8, 32)]),
                (os.makedev(0, 40), rawdisk.BTRFS_MAGIC, "/dev/sdd", [(8, 48)])):
            with mock.patch.object(rawdisk.os, "fstat", lambda fd, n=number: types.SimpleNamespace(st_dev=n)), \
                    mock.patch.object(cgroupfs, "fstype", lambda fd, m=magic: m), \
                    mock.patch.object(fusefence, "mount_of_fd", lambda fd, s=source: {"source": s}):
                self.assertEqual(sorted(self.disks.under(self.dir)), want, source)
        self.assertEqual(self.disks.under(f"{self.dir}/nada"), [])

    def test_a_circle_and_a_limit(self):
        self.disk("a", (253, 0), "x")
        self.disk("b", (253, 1), "x", over=("a",))
        os.symlink(f"{self.sys}/block/b", f"{self.sys}/block/a/slaves/b")
        self.assertEqual(self.names("a"), ["a", "b"])
        with mock.patch.object(rawdisk, "MAX_NODES", 1):
            self.assertEqual(self.names("a", of="below"), ["a"])
        self.assertEqual(self.disks.below([(99, 1)]), {(99, 1): ""}, "uno que ya no está")

    def test_the_nodes_that_talk_to_it(self):
        self.disk("sda", (8, 0))
        self.disk("nvme0n1", (259, 0), parts=(("nvme0n1p1", (259, 1)),))
        self.put("block/sda/device/scsi_generic/sg0/dev", "21:0\n")
        self.put("block/sda/device/bsg/0:0:0:0/dev", "246:0\n")
        self.put("class/nvme-generic/ng0n1/dev", "240:0\n")
        self.put("class/nvme/nvme0/dev", "241:0\n")
        self.assertEqual(self.disks.direct((8, 0)), {(21, 0), (246, 0)})
        self.assertEqual(self.disks.direct((259, 0)), {(240, 0), (241, 0)})
        self.assertEqual(self.disks.direct((253, 0)), set())

    def test_the_file_system_of_a_directory(self):
        from arx import cgroupfs
        self.disk("sda", (8, 0))
        self.numbers["/dev/sdb"] = (8, 16)
        os.makedirs(f"{self.sys}/fs/btrfs/uuid/devices/sdb")
        stat = lambda number: mock.patch.object(rawdisk.os, "fstat", lambda fd: types.SimpleNamespace(st_dev=number))  # noqa: E731
        kind = lambda n: mock.patch.object(cgroupfs, "fstype", lambda fd: n)  # noqa: E731
        for number, magic, want in ((os.makedev(8, 0), 0xEF53, [(8, 0)]), (os.makedev(0, 40), rawdisk.BTRFS_MAGIC, [(8, 16)]),
                                    (os.makedev(0, 40), rawdisk.ZFS_MAGIC, [(8, 0)]), (os.makedev(0, 40), 0x01021994, [])):
            with stat(number), kind(magic):
                self.assertEqual(self.disks.of_dir(self.dir, ["/dev/sda", "/dev/nada"]), want, magic)
        self.assertEqual(self.disks.of_dir(f"{self.dir}/nada"), [])
        self.put("fichero")
        self.assertEqual(self.disks.of_dir(f"{self.sys}/fichero"), [])

    def test_all_together(self):
        self.disk("sda", (8, 0), parts=(("sda1", (8, 1)), ("sda2", (8, 2))))
        self.disk("sdb", (8, 16), parts=(("sdb1", (8, 17)),))
        self.disk("sdc", (8, 32))
        self.disk("sdd", (8, 48))
        self.put("block/sda/device/scsi_generic/sg0/dev", "21:0\n")
        where = {"/var/lib/arx": [(8, 1)], "/": [(8, 32)]}
        files = [("/swapfile", "file"), ("/dev/sdb1", "partition")]
        with mock.patch.object(rawdisk.Disks, "of_dir", lambda d, path, zfs: where.get(path, [])):
            self.assertEqual(rawdisk.nodes(("/var/lib/arx",), {dev(8, 17)}, (8, 48), files=files, disks=self.disks), {
                dev(8, 17): cg.SWAP, dev(8, 0): DISK, dev(8, 1): DISK, dev(8, 16): DISK, dev(8, 32): DISK, dev(8, 48): DISK,
                dev(21, 0) | rawdisk.CHAR: DISK})
            self.assertEqual(rawdisk.nodes((), set(), files=[], disks=self.disks), {})
            with mock.patch.object(cg, "MAX_SWAPS", 2):
                self.assertEqual(rawdisk.nodes(("/var/lib/arx",), {dev(8, 17)}, files=[], disks=self.disks),
                                 {dev(8, 17): cg.SWAP, dev(8, 0): DISK}, "lo del swap, antes")

    def test_what_is_in_use_as_swap(self):
        self.put("swaps", "Filename\tType\tSize\n/dev/sda3 partition 5 0 -2\n/con\\040hueco/swap file 5 0 -3\nmal\n")
        self.assertEqual(rawdisk.swaps(f"{self.sys}/swaps"), [("/dev/sda3", "partition"), ("/con hueco/swap", "file")])
        self.assertEqual(rawdisk.swaps(f"{self.sys}/nada"), [])

    def test_where_it_resumes_from(self):
        for resume, offset, want in (("8:3\n", "0\n", ((8, 3), False)), ("8:3\n", "34816\n", ((8, 3), True)),
                                     ("0:0\n", "0\n", (None, False)), ("", "", (None, False))):
            self.put("resume", resume)
            self.put("offset", offset)
            with mock.patch.object(cg, "RESUME", f"{self.sys}/resume"), mock.patch.object(cg, "RESUME_OFFSET", f"{self.sys}/offset"):
                self.assertEqual(cg.resumes_from(), want)


# ── quién los abre ───────────────────────────────────────────────────────────
class Who(unittest.TestCase):
    def test_the_ones_that_show_anything(self):
        for name in ("dd", "cat", "debugfs", "busybox", "bash", "python3.13", "perl", "perl5.36", "partclone.ext4", "vim.basic",
                     "ld-linux-x86-64.so.2", "ld-2.31.so", "gawk", "xfs_db", "losetup"):
            self.assertTrue(rawdisk.generic(f"/usr/bin/{name}"), name)
        for name in ("smartctl", "nvme", "hdparm", "ata_id", "ldconfig", "veeamagent", "udisksd"):
            self.assertFalse(rawdisk.generic(f"/usr/sbin/{name}"), name)
        self.assertEqual([n for n in rawdisk.TOOLS if rawdisk.generic(n)], [])

    def test_the_ones_that_are_noted(self):
        for ok, want in ((True, True), (False, False), (None, False)):
            with mock.patch.object(tpmusers, "verdict", lambda path, ok=ok: ok):
                self.assertIs(rawdisk.usual("/usr/sbin/nvme"), want)
                self.assertFalse(rawdisk.usual("/usr/bin/dd"))

    def test_the_program_of_one_that_is_gone(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for name in ("a/nvme", "b/otro", "a/enlace"):
            os.makedirs(os.path.dirname(f"{d}/{name}"), exist_ok=True)
            if name == "a/enlace":
                os.symlink(f"{d}/a/nvme", f"{d}/{name}")
            else:
                with open(f"{d}/{name}", "w"):
                    pass
        os.symlink(f"{d}/a", f"{d}/a2")
        mask = (1 << rawdisk.INO_BITS) - 1
        nvme, other = (os.stat(f"{d}/{n}").st_ino & mask for n in ("a/nvme", "b/otro"))
        with mock.patch.object(kshield, "TOOL_DIRS", (f"{d}/a", f"{d}/a2", f"{d}/nada")), \
                mock.patch.object(rawdisk, "UDEV_DIRS", (f"{d}/b",)):
            self.assertEqual(rawdisk.path_of(nvme, "nvme"), f"{d}/a/nvme")
            self.assertEqual(rawdisk.path_of(nvme, "hilo"), f"{d}/a/nvme")
            self.assertEqual(rawdisk.path_of(other, "otro"), f"{d}/b/otro")
            self.assertIsNone(rawdisk.path_of(1, "nvme"))
            same = [types.SimpleNamespace(path=f"{d}/x{i}", name=f"x{i}", inode=lambda: 7, is_symlink=lambda: False) for i in (1, 2)]
            with mock.patch.object(rawdisk.os, "scandir", lambda d: mock.MagicMock(__enter__=lambda s: iter(same))):
                self.assertEqual(rawdisk.path_of(7, "x2"), f"{d}/x2", "el mismo número en otro sistema de ficheros: por su nombre")
                self.assertIsNone(rawdisk.path_of(7, "y"))

    def test_every_known_reader_of_systemd_is_looked_for_where_it_lives(self):
        """systemd-gpt-auto-generator no está con los demás de systemd, sino con los generadores."""
        from arx.modules import procid
        self.assertIn("systemd-gpt-auto-generator", rawdisk.TOOLS)
        self.assertIn("/usr/lib/systemd/system-generators", kshield.TOOL_DIRS)
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        exe = f"{d}/systemd-gpt-auto-generator"
        with open(exe, "w"):
            pass
        os.chmod(exe, 0o755)
        dirs = tuple(d if x == "/usr/lib/systemd/system-generators" else f"{d}/nada" for x in kshield.TOOL_DIRS)
        with mock.patch.object(kshield, "TOOL_DIRS", dirs), mock.patch.object(rawdisk, "UDEV_DIRS", ()), \
                mock.patch.object(procid, "trusted_file", lambda p: p):
            self.assertEqual(list(kshield.find_tools(rawdisk.TOOLS)), [exe])
            self.assertEqual(rawdisk.path_of(os.stat(exe).st_ino & (1 << rawdisk.INO_BITS) - 1, "systemd-gpt-aut"), exe)

    def test_who_asked(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(f"{d}/9")
        with open(f"{d}/nvme", "w"):
            pass
        os.symlink(f"{d}/nvme", f"{d}/9/exe")
        ino = os.stat(f"{d}/nvme").st_ino & (1 << rawdisk.INO_BITS) - 1
        ask = lambda target, pid=9: cg.asker({"sender": pid, "target": target, "comm": "nvme"}, d)  # noqa: E731
        with mock.patch.object(rawdisk, "path_of", lambda ino, comm: f"{comm}-{ino}"), \
                mock.patch.object(cg, "box_of", lambda pid, proc: "agente" if pid == 9 else None), \
                mock.patch.object(cg, "_box_with", lambda ino: "copias" if ino == 5 else None):
            for code in (DISK, cg.SWAP):
                at = code | ino << cg.INO_SHIFT
                self.assertEqual(ask(at), {"session": False, "exe": f"{d}/nvme"})
                self.assertEqual(ask(at | cg.WIDE | cg.IN_SESSION), {"session": True, "exe": f"{d}/nvme"})
            self.assertEqual(ask(DISK | 7 << cg.INO_SHIFT)["exe"], "nvme-7", "ese pid ya es de otro")
            self.assertEqual(ask(DISK | 7 << cg.INO_SHIFT, 10)["exe"], "nvme-7")
            self.assertIsNone(ask(DISK, 10)["exe"])
            for ino, pid, want in ((5, 9, "agente"), (5, 10, "copias"), (6, 10, "?"), (0, 10, "?")):
                self.assertEqual(ask(DISK | cg.IN_BOX | ino << cg.INO_SHIFT, pid), {"session": False, "exe": None, "box": want})
            self.assertEqual(ask(cg.KCORE), {})

    def test_the_container_of_one_that_is_gone(self):
        from arx.modules import containers
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for name in ("system.slice/x.scope", "system.slice/docker-abc.scope", "/".join("abcdefghij")):
            os.makedirs(f"{d}/{name}")
        ino = lambda name: os.stat(f"{d}/{name}").st_ino & (1 << rawdisk.INO_BITS) - 1  # noqa: E731
        with mock.patch.object(containers, "identify", lambda cg: {"runtime": "docker"} if "docker-" in cg else None), \
                mock.patch.object(containers, "image_name", lambda box: self.image):
            for self.image, want in (("copias:1", "copias:1"), (None, "docker")):
                self.assertEqual(cg._box_with(ino("system.slice/docker-abc.scope"), d), want)
            self.assertIsNone(cg._box_with(ino("system.slice/x.scope"), d))
            self.assertIsNone(cg._box_with(1, d))


class TheWeek(unittest.TestCase):
    BASE = {"modules": [], "loaders": [], "boxes": [], "hibernate": "", "at": 1, "week": 0, "readers": [], "reader_boxes": []}

    def setUp(self):
        self.c, self.on = cg.CoreGuard(), True
        self.c.base = self.base = dict(self.BASE)
        self.c.flags = lambda: {DISK: RULE | LEARN} if self.on else {}
        self.good = {"/usr/sbin/nvme", "/usr/sbin/otro"}
        p = mock.patch.object(rawdisk, "usual", lambda path: path in self.good)
        p.start()
        self.addCleanup(p.stop)

    def turn(self, now, trusted=True):
        """Una vuelta, como en el gate: guarda lo que le pidan guardar."""
        base, added = self.c.week(self.base, now, trusted)
        if base is not None:
            self.base = base
            self.c.kept(base)
        return base is not None, added

    def test_it_counts_the_time_it_runs(self):
        self.assertEqual(self.turn(100), (False, {}))
        self.assertEqual(self.turn(3699), (False, {}))
        self.assertEqual(self.c.left(), rawdisk.WEEK_S - 3599)
        self.assertEqual(self.turn(3700), (True, {}))
        self.assertEqual((self.base["week"], self.c.left(), self.c.ran), (3600, rawdisk.WEEK_S - 3600, 0))
        self.on = False                                     # sin esa regla puesta no cuenta
        self.turn(99999)
        self.on = True
        self.turn(100000)
        self.assertEqual(self.c.left(), rawdisk.WEEK_S - 3600 - 1)
        self.assertEqual(self.turn(200000 + rawdisk.WEEK_S), (True, {}))
        self.assertEqual((self.base["week"], self.c.left()), (rawdisk.WEEK_S, 0))
        self.assertEqual(self.turn(900000 + rawdisk.WEEK_S), (False, {}))
        self.assertEqual(self.c.ran, 0)

    def test_it_ends_on_time(self):
        self.base["week"] = rawdisk.WEEK_S - 10
        self.turn(0)
        self.assertEqual(self.turn(9.5), (False, {}))
        self.assertEqual(self.c.left(), 1, "medio segundo cuenta como uno")
        self.assertEqual(self.turn(10), (True, {}))
        self.assertEqual(self.c.left(), 0)

    def test_who_opens_them(self):
        self.assertTrue(self.c.met("/usr/sbin/nvme", None))
        self.assertTrue(self.c.met(None, "copias"))
        for exe, box in (("/usr/bin/dd", None), (None, None), (None, "?")):
            self.assertFalse(self.c.met(exe, box), (exe, box))
        self.c.at = 5
        self.assertEqual(self.turn(1), (True, {"readers": ["/usr/sbin/nvme"], "reader_boxes": ["copias"]}))
        self.assertEqual((self.base["readers"], self.base["reader_boxes"]), (["/usr/sbin/nvme"], ["copias"]))
        self.assertIsNone(self.c.at, "y a los mapas en esa vuelta")
        self.assertTrue(self.c.met("/usr/sbin/nvme", None))
        self.assertEqual(self.turn(2), (False, {}), "ya estaba")
        self.assertTrue(self.c.met("/usr/sbin/otro", None))
        self.assertEqual(self.turn(3), (True, {"readers": ["/usr/sbin/otro"]}))
        self.assertEqual(self.base["readers"], ["/usr/sbin/nvme", "/usr/sbin/otro"])
        self.assertTrue(self.c.usual("copias", DISK))
        self.assertFalse(self.c.usual("copias"))
        self.c.base = {**self.base, "week": rawdisk.WEEK_S}
        self.assertFalse(self.c.met("/usr/sbin/nvme", None), "después de la semana, nadie")

    def test_without_a_checked_state(self):
        self.c.met("/usr/sbin/nvme", None)
        self.assertEqual(self.turn(1, trusted=False), (False, {}))
        self.assertEqual(self.c.week(None, 2, True), (None, {}))
        self.assertEqual(self.turn(3)[1], {"readers": ["/usr/sbin/nvme"]}, "en cuanto lo está")

    def test_what_an_account_changed_meanwhile_stays(self):
        self.c.met("/usr/sbin/nvme", None)
        self.base = {**self.base, "hibernate": "accepted"}
        self.turn(1)
        self.assertEqual(self.base["hibernate"], "accepted")

    def test_what_is_asked_of_whom(self):
        week = rawdisk.WEEK_S
        for nodes, base, want in (({}, {}, 0), ({SDA: cg.SWAP}, {}, 0), ({SDA: DISK}, {}, RULE | LEARN),
                                  ({SDA: DISK}, {"week": week}, RULE), ({SDA: DISK}, {"week": week, "reader_boxes": ["x"]}, RULE | BOXES),
                                  ({SDA: DISK}, {"reader_boxes": ["x"]}, RULE | LEARN | BOXES)):
            self.c.nodes, self.c.base = nodes, {**self.BASE, **base}
            self.assertEqual(self.c._disk_rule(), want, (nodes, base))
            self.assertEqual(cg.rules(self.c.base, True, disks=want).get(DISK, 0), want)
        self.assertNotIn(DISK, cg.rules(self.BASE, True, memory=False, disks=RULE))

    def test_when_they_are_looked_at(self):
        names, looked = ["sda"], []
        with mock.patch.object(rawdisk.Disks, "names", lambda d: list(names)), mock.patch.object(rawdisk, "swaps", list), \
                mock.patch.object(cg, "swap_ids", lambda: {7}), \
                mock.patch.object(cg, "resumes_from", lambda: ((8, 3), self.in_file)), \
                mock.patch.object(rawdisk, "nodes", lambda *a: looked.append(a) or {SDA: DISK}):
            self.in_file = False
            for now, places, zfs, n in ((0, ("/a",), [], 1), (59, ("/a",), [], 1), (60, ("/a",), [], 2), (61, (), [], 3),
                                        (62, (), ["/dev/sdb"], 4)):
                self.c.disks(now, places, zfs)
                self.assertEqual(len(looked), n, now)
            self.assertEqual((looked[0], self.c.nodes), ((("/a",), {7}, None, []), {SDA: DISK}))
            names.append("dm-0")                            # un dispositivo nuevo, en la vuelta siguiente
            self.c.disks(63, (), ["/dev/sdb"])
            self.in_file = True
            self.c.disks(64, (), ["/dev/sdb"])
            self.assertEqual((len(looked), looked[-1]), (6, ((), {7}, (8, 3), ["/dev/sdb"])))

    def test_the_maps_follow_them(self):
        with mock.patch.object(cg, "grants", lambda *a: {}), mock.patch.object(cg, "uprobe_pmu", lambda: 9):
            self.c.at, self.c.nodes = 0, {SDA: DISK}
            self.c.prepare(None)
            self.assertEqual(self.c._want["swaps"], {u32(SDA): u32(DISK)})
            self.assertEqual(self.c._want["core"][u32(DISK)], (RULE | LEARN, 0))
            self.assertFalse(self.c.due(1, False))
            self.c.nodes = {SDA: DISK, dev(253, 0): DISK}
            self.assertTrue(self.c.due(1, False))
            self.c.prepare(None)
            self.assertFalse(self.c.due(1, False))
            self.assertTrue(self.c.due(cg.LOOK_S, False), "y al acabar la semana")

    def test_what_is_said(self):
        said = lambda target, **k: (a := {"sender": 9, "target": target}, a.update(k), self.c.tells_disk(a), a)[2:]  # noqa: E731
        self.c.base = {**self.BASE, "reader_boxes": ["copias"]}
        who = {}
        with mock.patch.object(cg, "asker", lambda a: dict(who)):
            for asked, target, sender, want in (
                    ({"session": False, "exe": "/usr/sbin/nvme"}, DISK | cg.WIDE, 9, False),
                    ({"session": True, "exe": "/usr/sbin/nvme"}, DISK | cg.WIDE, 9, True),
                    ({"session": False, "exe": "/usr/bin/dd"}, DISK | cg.WIDE, 9, True),
                    ({"session": False, "exe": "/usr/sbin/nvme"}, DISK, 9, True),
                    ({"session": False, "exe": "/usr/sbin/nvme"}, DISK | cg.WIDE, 1, True),
                    ({"session": False, "exe": None, "box": "copias"}, DISK | cg.WIDE, 9, False),
                    ({"session": False, "exe": None, "box": "copias"}, DISK, 9, True),
                    ({"session": False, "exe": None, "box": "?"}, DISK | cg.WIDE, 9, True)):
                who = asked
                got, a = said(target, sender=sender)
                self.assertIs(got, want, (asked, target, sender))
                self.assertEqual({k: a.get(k) for k in asked}, asked)
                self.assertEqual("left" in a, want)
            self.assertEqual({k: v for k, v in self.c.new.items() if v}, {"readers": {"/usr/sbin/nvme"}})
            self.c.base["week"] = rawdisk.WEEK_S
            who = {"session": False, "exe": None, "box": "copias"}
            self.assertFalse(said(DISK | cg.WIDE)[0], "después de la semana, los de entonces")
            who = {"session": False, "exe": "/usr/sbin/nvme"}
            got, a = said(DISK)
            self.assertEqual((got, "left" in a), (True, False))
            self.c.new["readers"].clear()
            self.assertTrue(said(DISK | cg.WIDE)[0])
            self.c.window = True                    # con una ventana, se apunta y no se dice; en una sesión, ni se apunta
            self.assertFalse(said(DISK | cg.WIDE)[0])
            self.assertEqual(self.c.new["readers"], {"/usr/sbin/nvme"})
            who = {"session": False, "exe": None, "box": "respaldos"}
            self.assertFalse(said(DISK | cg.WIDE)[0])
            self.assertEqual(self.c.new["reader_boxes"], {"respaldos"})
            who = {"session": True, "exe": "/usr/bin/dd"}
            self.assertFalse(said(DISK | cg.WIDE)[0])
            self.assertEqual(self.c.new["readers"], {"/usr/sbin/nvme"})


class TheExecutables(unittest.TestCase):
    def test_each_list(self):
        from arx.modules import procid, unitpowers
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for n in ("smartctl", "hdparm", "sgdisk", "dd", "runc"):
            with open(f"{d}/{n}", "w"):
                pass
        with mock.patch.object(kshield, "TOOL_DIRS", (d,)), mock.patch.object(procid, "trusted_file", lambda p: p != "/tmp/x" or None), \
                mock.patch.object(kshield, "verified_files", frozenset), mock.patch.object(kshield, "engine_runtimes", lambda comms=(): []), \
                mock.patch.object(kshield, "engine_owned", lambda e: frozenset()), mock.patch.object(unitpowers, "interpreters", dict):
            named, more = kshield.exempt_sets({f"{d}/dd": kshield.X_DISK | 1 << 20, "/tmp/x": kshield.X_DISK, f"{d}/runc": kshield.X_DISK})
            self.assertEqual(named, {f"{d}/smartctl": kshield.X_SWAP | kshield.X_DISK, f"{d}/hdparm": kshield.X_SWAP,
                                     f"{d}/sgdisk": kshield.X_DISK, f"{d}/runc": kshield.X_RUNTIME})
            self.assertEqual(more, {f"{d}/dd": kshield.X_DISK, f"{d}/runc": kshield.X_DISK})
            self.assertEqual(kshield.exempt_paths({f"{d}/runc": kshield.X_DISK})[f"{d}/runc"], kshield.X_RUNTIME | kshield.X_DISK)
            with mock.patch.object(cg, "file_ids", lambda want: {p: os.path.basename(p) for p in want}):
                got = cg.allowed({f"{d}/dd": kshield.X_DISK}, readers=["/usr/sbin/nvme", "/tmp/x"])
        both, service = 1 << DISK, 1 << DISK + cg.SERVICE
        self.assertEqual(got, {"smartctl": 1 << cg.SWAP | both, "hdparm": 1 << cg.SWAP, "sgdisk": both, "dd": service, "nvme": service})
        for bits, session, want in ((both, True, True), (both, False, True), (service, False, True), (service, True, False),
                                    (1 << cg.KCORE + cg.SERVICE, False, True), (1 << cg.KCORE + cg.SERVICE, True, False), (0, False, False)):
            code = cg.KCORE if bits == 1 << cg.KCORE + cg.SERVICE else DISK
            self.assertIs(cg.lets(bits, code, session), want, (bits, session))

    def test_the_maintenance_of_a_server(self):
        """Agrandar, revisar, arrancar y repartir los discos: por su paquete, en la sesión de quien administra y en un servicio."""
        from arx.modules import procid
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        tools = ("resize2fs", "tune2fs", "xfs_repair", "e2fsck", "fsck", "systemd-fsck", "fsck.fat", "grub-install", "grub2-install",
                 "grub-bios-setup", "grub-probe", "lvm", "dmeventd", "lvmpolld", "mdadm", "cryptsetup", "sfdisk", "parted")
        for n in (*tools, "dd"):
            with open(f"{d}/{n}", "w"):
                pass
        with mock.patch.object(kshield, "TOOL_DIRS", (d,)), mock.patch.object(procid, "trusted_file", lambda p: p), \
                mock.patch.object(kshield, "verified_files", frozenset), mock.patch.object(kshield, "engine_runtimes", lambda comms=(): []), \
                mock.patch.object(kshield, "engine_owned", lambda e: frozenset()), \
                mock.patch.object(cg, "file_ids", lambda want: {p: os.path.basename(p) for p in want}):
            got, kept = cg.allowed({}), cg.allowed({f"{d}/dd": kshield.X_DISK})
        for n in tools:
            for session in (True, False):
                self.assertTrue(cg.lets(got.get(n, 0), DISK, session), n)
        self.assertNotIn("dd", got)
        # la copia de un proveedor con dd: el servicio, cuando se acepta; en una sesión, con la ventana
        self.assertEqual([cg.lets(kept["dd"], DISK, session) for session in (True, False)], [False, True])

    def test_what_shows_the_contents_is_not_one_of_the_tools(self):
        self.assertTrue(set(rawdisk.SHOW) <= set(kshield.SWAP_TOOLS))
        self.assertFalse(set(rawdisk.SHOW) & set(rawdisk.TOOLS))
        self.assertFalse(set(rawdisk.TOOLS) & set(kshield.SWAP_TOOLS), "cada una, en una lista")

    def test_the_maturing_base_does_not_take_them(self):
        from arx.modules import procid
        with mock.patch.object(baseline, "accept", return_value=True) as accept, \
                mock.patch.object(guard.response, "record"), mock.patch.object(procid, "trusted_file", lambda p: p):
            for bits, want in ((kshield.X_DISK, False), (kshield.X_DISK | kshield.X_SWAP, False), (kshield.X_SWAP, True)):
                f = {"kind": "disk_read", "set": "kernel_exempt", "item": f"/usr/sbin/x|{bits}"}
                self.assertIs(guard._adopt_kernel_exempt(f), want, bits)
            self.assertFalse(guard._adopt_kernel_exempt({"set": "kernel_exempt", "item": "mal"}))
        accept.assert_called_once_with("kernel_exempt", f"/usr/sbin/x|{kshield.X_SWAP}")


# ── en el gate ───────────────────────────────────────────────────────────────
class InTheKeeper(unittest.TestCase):
    def setUp(self):
        self.k = k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.cfg, k.auth, k.unlocked_until, k.mod_unlocked_until, k.events = {}, {}, 0.0, 0.0, []
        k.lock, k.state_lock = threading.Lock(), threading.RLock()
        k._seal_ready, k._auth_recheck, k._state_unverified = True, None, False
        k._persist_auth, k._sync_memlock, k.memlock = mock.Mock(return_value=True), mock.Mock(), lambda: True
        k.sec, k._registered = Sec(), lambda: True
        self.nodes = {SDA: DISK}
        self.maps = {1: {}, 2: {}, 3: {}, 4: {}}
        for p in (mock.patch.object(cg, "foreign_modules", list), mock.patch.object(cg, "loaders", lambda skip: ([], [])),
                  mock.patch.object(selfprotect, "_main_pid", lambda unit: None),
                  mock.patch.object(bpflsm, "map_update", lambda fd, k, v: self.maps[fd].update({k: v})),
                  mock.patch.object(bpflsm, "map_delete", lambda fd, k: self.maps[fd].pop(k)),
                  mock.patch.object(bpflsm, "map_items", lambda fd, *a: dict(self.maps[fd])),
                  mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 0),
                  mock.patch.object(cg, "file_ids", lambda want: {p: p.encode().ljust(16) for p in want}),
                  mock.patch.object(kshield, "exempt_sets", lambda learned: ({}, {})),
                  mock.patch.object(kshield, "strict_devmem", lambda: True), mock.patch.object(cg, "uprobe_pmu", lambda: 9),
                  mock.patch.object(rawdisk, "usual", lambda path: path == "/usr/sbin/nvme"),
                  mock.patch("arx.modules.procid.trusted_file", lambda p: p),
                  mock.patch.object(rawdisk, "nodes", lambda *a: dict(self.nodes)),
                  mock.patch.object(selfprotect.config, "existing_state_dir", lambda: "/var/lib/arx"),
                  mock.patch.object(selfprotect.config, "existing_config_dir", lambda: None)):
            p.start()
            self.addCleanup(p.stop)

    def rule(self):
        return cg.RULE.unpack(self.maps[1][u32(DISK)])[0]

    def test_from_the_first_round_to_the_end_of_the_week(self):
        k, now = self.k, [1000.0]
        k._core().told = False
        with mock.patch.object(selfprotect.time, "monotonic", lambda: now[0]):
            k._sync_core()
            self.assertEqual((self.rule(), self.maps[3]), (RULE | LEARN, {u32(SDA): u32(DISK)}))
            a = {"sender": 9, "sig": cg.CORE_MARK, "n": 1, "target": DISK | cg.WIDE, "uid": 0, "comm": "nvme"}
            with mock.patch.object(cg, "asker", lambda a: {"session": False, "exe": "/usr/sbin/nvme"}):
                self.assertFalse(k._core_told(a, 7))
            now[0] += 1
            k._sync_core()
            self.assertEqual(k.auth["host"]["core"]["readers"], ["/usr/sbin/nvme"])
            self.assertEqual(self.maps[2], {b"/usr/sbin/nvme".ljust(16): u32(1 << DISK + cg.SERVICE)})
            self.assertEqual([(e["action"], e["added"], e["later"]) for e in k.events],
                             [("self_host_core", {"readers": ["/usr/sbin/nvme"]}, False)])
            now[0] += rawdisk.WEEK_S
            k._sync_core()
            self.assertEqual((self.rule(), k.auth["host"]["core"]["week"]), (RULE, rawdisk.WEEK_S))
            kept = k._persist_auth.call_count
            now[0] += rawdisk.WEEK_S
            k._sync_core()
            self.assertEqual((k._persist_auth.call_count, len(k.events)), (kept, 1))

    def test_a_base_that_changed_meanwhile(self):
        core = mock.Mock(week=lambda had, now, trusted: ({"week": 5}, {"readers": ["/x"]}))
        self.k.auth = {"host": {"core": {"week": 1}}}
        with mock.patch.object(self.k, "_keep_core", return_value=False) as keep:
            self.k._disk_week(core, 1)
        keep.assert_called_once_with({"week": 5}, {"week": 1})
        core.kept.assert_not_called()
        self.assertEqual(self.k.events, [])

    def test_where_its_own_files_are(self):
        k = self.k
        for k._totp_key_retry, k._totp_key in ((False, None), (True, None), (False, b"k" * 32)):       # con el TPM, también
            self.assertEqual(k._own_places(), ("/var/lib/arx", "/usr/lib/arx"))
        with mock.patch.object(cg.CoreGuard, "disks") as disks:
            k.zfs_devices, k.zfs_at = ["/dev/sdb"], selfprotect.time.monotonic()
            k._sync_core()
        self.assertEqual(disks.call_args[0][1:], (("/var/lib/arx", "/usr/lib/arx"), ["/dev/sdb"]))

    def test_what_goes_in_the_event(self):
        k = self.k
        k.sg = k.mg = k.kc = None
        k._gates_that_left, k._who_tried = dict, lambda tried: []
        k.sec.lost, at = 0, DISK | cg.IN_SESSION | 5 << cg.INO_SHIFT
        k.sec.attempts = lambda: [{"sender": 9, "sig": cg.CORE_MARK, "n": 1, "target": at, "uid": 0, "comm": "dd"}]
        with mock.patch.object(selfprotect, "_whose_login", lambda pid: {"session": None}), \
                mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/bin/otro"), \
                mock.patch.object(rawdisk, "path_of", lambda ino, comm: "/usr/bin/dd" if ino == 5 else None):
            ev, = [e for e in k.poll() if e.get("sig") == cg.CORE_MARK]
            self.assertEqual((ev["session"], ev["exe"], ev["left"]), (True, "/usr/bin/dd", rawdisk.WEEK_S))
            at = DISK
            ev, = [e for e in k.poll() if e.get("sig") == cg.CORE_MARK]
            self.assertEqual((ev["session"], ev["exe"]), (False, None), "el de ese pid ya es otro")

    def test_what_is_known(self):
        self.assertEqual(cg.known({"box": None, "exe": None, "session": False, "units": [], "n": 5}),
                         {"exe": None, "session": False, "units": []})
        self.assertEqual(cg.known({"box": "x", "left": 5}), {"box": "x", "left": 5})


# ── lo que ve la persona ─────────────────────────────────────────────────────
class WhatThePersonSees(unittest.TestCase):
    E = {"action": "self_denied", "sig": cg.CORE_MARK, "sender": 9, "comm": "dd", "exe": "/usr/bin/dd", "uid": 0, "n": 2,
         "target": DISK}

    def find(self, **e):
        f, = selfprotect.findings([{**self.E, **e}])
        return f

    def test_a_service(self):
        f = self.find(session=False)
        self.assertEqual((f["kind"], f["sev"], f["set"], f["item"]),
                         ("disk_read", "high", "kernel_exempt", f"/usr/bin/dd|{kshield.X_DISK}"))
        self.assertIn("el núcleo frenó a dd (pid 9, uid 0) cuando intentó abrir en crudo un disco entero", f["detail"])
        self.assertIn("sudo arx accept <id>", f["why"])
        self.assertNotIn("semana", f["why"])
        week = self.find(session=False, target=DISK | cg.WIDE, left=86401)
        self.assertEqual((week["kind"], week["sev"], week["item"]), ("disk_read", "med", f["item"]))
        self.assertIn("dd (pid 9, uid 0) abrió en crudo un disco entero", week["detail"])
        self.assertIn("quedan 2 días", week["why"])
        self.assertIn("sudo arx accept <id>", week["why"])
        self.assertNotEqual(week["fp_key"], f["fp_key"])
        gone = self.find(session=False, exe=None)
        self.assertNotIn("item", gone)
        self.assertNotEqual(gone["fp_key"], self.find(session=False, exe=None, comm="cat")["fp_key"])

    def test_a_session(self):
        from arx.modules import privwatch
        with mock.patch.object(privwatch, "_is_admin", lambda uid: {1000: True, 1001: False}.get(uid)):
            for target in (DISK, DISK | cg.WIDE):
                for uid, sev in ((1000, "med"), (1001, "crit"), (None, "med")):
                    f = self.find(session=True, loginuid=uid, target=target | cg.IN_SESSION | 5 << cg.INO_SHIFT, left=5)
                    self.assertEqual(f["sev"], sev, (target, uid))
                    self.assertNotIn("item", f)
                    self.assertIn("sudo arx protect modules unlock --minutes 10", f["why"])
                    self.assertEqual("quedan 1 días" in f["why"], target != DISK)

    def test_a_container(self):
        for box, where in (("copias:1", "en el contenedor copias:1"), ("?", "en un contenedor")):
            for target, sev in ((DISK, "high"), (DISK | cg.WIDE, "med")):
                f = self.find(session=False, box=box, target=target, left=5, exe=None)
                self.assertEqual((f["sev"], f["target"]["container"], "item" in f), (sev, box, False))
                self.assertIn(where, f["detail"])
                self.assertIn("sudo arx protect modules unlock --minutes 10", f["why"])

    def test_what_systemd_opens_for_a_unit(self):
        self.assertIn("x.service", self.find(session=False, sender=1, units=["x.service"])["why"])

    def test_what_entered_in_the_base(self):
        exe, = selfprotect.findings([{"action": "self_host_core", "added": {"readers": ["/usr/sbin/nvme"]}, "later": False}])
        self.assertEqual(exe["sev"], "info")
        self.assertIn("discos enteros abiertos en crudo, por nvme", exe["detail"])
        self.assertIn("primera semana", exe["why"])
        box, = selfprotect.findings([{"action": "self_host_core", "added": {"reader_boxes": ["copias"]}, "later": False}])
        self.assertEqual(box["sev"], "med")
        self.assertIn("el contenedor copias", box["detail"])

    def test_the_status(self):
        lines = lambda rule, left=0: [ln for ln in cg.status_lines(  # noqa: E731
            {"coreguard": {"on": True, "rules": {"disk": rule}, "left": left, "base": None}}) if "discos enteros" in ln]
        self.assertIn("quedan 2 días", lines(RULE | LEARN, 86401)[0])
        self.assertIn("espera a una ventana", lines(RULE)[0])
        self.assertEqual(lines(0), [])
        c = cg.CoreGuard()
        c.base = dict(TheWeek.BASE)
        self.assertEqual(c.status()["left"], rawdisk.WEEK_S)

    def test_the_tables(self):
        self.assertEqual(attack.BY_KIND["disk_read"], ("T1006",))
        self.assertIn("T1006", attack.NAMES)
        self.assertIn("disk_read", guard.LEARNING_KINDS)
        self.assertIn("disk_read", kinds.FINDING_KINDS)
        self.assertEqual(intrusion.tactic_of({"kind": "disk_read", "cls": intrusion.PRIVESC}), intrusion.TA_CRED)
        self.assertIn("disk_read", intrusion.KERNEL_COVER_KINDS)
        self.assertEqual(set(intrusion._KERNEL_COVER_CLASS), intrusion.KERNEL_COVER_KINDS)


if __name__ == "__main__":
    unittest.main()

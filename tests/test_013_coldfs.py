"""0.1.3 · los sistemas de ficheros de un disco que no está en marcha: qué hay en cada partición, qué monta el servidor y
los de varios como uno solo. Lo que monta de verdad está en test_013_coldfs_root.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import gzip  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
import uuid  # noqa: E402
import zlib  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import coldfs, ext4raw, verifydisk  # noqa: E402

DATA = os.path.join(os.path.dirname(__file__), "data", "ext4")
ONE, TWO = uuid.UUID(int=0x1111 << 96 | 7), uuid.UUID(int=0x2222 << 96 | 9)


def xfs(u, label=""):
    raw = bytearray(4096)
    raw[:4], raw[32:48] = b"XFSB", u.bytes
    raw[108:120] = label.encode("ascii").ljust(12, b"\0")
    return bytes(raw)


def btrfs(u, label=""):
    raw = bytearray(0x11000)
    raw[0x10020:0x10030], raw[0x10040:0x10048] = u.bytes, b"_BHRfS_M"
    raw[0x1012B:0x1012B + len(label)] = label.encode("ascii")
    return bytes(raw)


def vfat(serial, label="EFI"):
    raw = bytearray(4096)
    raw[82:90], raw[510:512] = b"FAT32   ", b"\x55\xaa"
    raw[67:71], raw[71:82] = struct.pack("<I", serial), label.encode("ascii").ljust(11)
    return bytes(raw)


def gpt(parts, sector=512):
    """Una tabla GPT con esas particiones (tipo, uuid, etiqueta, primer sector, último), también para el núcleo."""
    raw = bytearray(sector * 40)
    raw[510:512] = b"\x55\xaa"
    raw[446:462] = struct.pack("<B3sB3sII", 0, b"\0\2\0", 0xEE, b"\xff" * 3, 1, 0xFFFFFFFF)
    for i, (kind, u, label, first, last) in enumerate(parts):
        entry = kind + u.bytes_le + struct.pack("<QQQ", first, last, 0) + label.encode("utf-16-le").ljust(72, b"\0")
        raw[2 * sector + i * 128:2 * sector + (i + 1) * 128] = entry
    end = max(p[4] for p in parts)
    table = zlib.crc32(raw[2 * sector:2 * sector + 128 * 128])
    head = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, 1, end + 1, 34, end, bytes(16), 2, 128, 128, table)
    raw[sector:sector + 92] = head[:16] + struct.pack("<I", zlib.crc32(head)) + head[20:]
    return bytes(raw)


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def image(self, pieces, name="disk.img"):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as f:
            for off, data in pieces:
                f.seek(off)
                f.write(data)
            f.truncate(max(off + len(data) for off, data in pieces) + 4096)
        return path

    def fd(self, path):
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        return fd

    def server(self, path):
        s = coldfs.Server(path)
        self.addCleanup(s.close)
        return s


LINUX = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le


class WhatIsOnADisk(Files):
    def test_the_partitions_of_a_gpt(self):
        for sector in (512, 4096):
            with self.subTest(sector=sector):
                raw = gpt([(coldfs.ESP_GUID, ONE, "EFI", 64, 127), (LINUX, TWO, "raíz", 128, 255)], sector)
                _disk, esp, root = coldfs.partitions(self.fd(self.image([(0, raw)], f"{sector}.img")))
                self.assertEqual((esp["off"], esp["size"], esp["n"], esp["esp"]), (64 * sector, 64 * sector, 1, True))
                self.assertEqual((root["partuuid"], root["partlabel"], root["esp"]), (str(TWO), "raíz", False))

    def test_the_partitions_of_an_mbr(self):
        raw = bytearray(512)
        raw[440:444], raw[510:512] = struct.pack("<I", 0xCAFE0123), b"\x55\xaa"
        raw[446 + 4], raw[446 + 16 + 4] = 0x83, 0xEF
        struct.pack_into("<II", raw, 446 + 8, 2048, 4096)
        struct.pack_into("<II", raw, 446 + 24, 8192, 100)
        got = coldfs.partitions(self.fd(self.image([(0, bytes(raw))])))
        self.assertEqual([(p["off"], p["partuuid"], p["esp"]) for p in got[1:]],
                         [(2048 * 512, "cafe0123-01", False), (8192 * 512, "cafe0123-02", True)])

    def test_each_file_system(self):
        path = self.image([(0, xfs(ONE, "datos")), (1 << 20, btrfs(TWO, "sistema")), (2 << 20, vfat(0x1234ABCD)),
                           (3 << 20, bytes(512) + b"LABELONE"), (4 << 20, b"LUKS\xba\xbe"), (5 << 20, bytes(4096)),
                           (6 << 20, bytes(4096) + b"\xfc\x4e\x2b\xa9"), (7 << 20, bytes(4096))])
        fd = self.fd(path)
        got = [coldfs.identify(fd, n << 20) for n in range(8)]
        self.assertEqual(got[0], {"type": "xfs", "uuid": str(ONE), "label": "datos"})
        self.assertEqual(got[1], {"type": "btrfs", "uuid": str(TWO), "label": "sistema"})
        self.assertEqual(got[2], {"type": "vfat", "uuid": "1234-ABCD", "label": "EFI"})
        self.assertEqual([g and g["type"] for g in got[3:]], ["lvm", "luks", None, "raid", None])

    def test_what_the_server_mounts(self):
        got = coldfs.fstab("# comentario\nUUID=b /boot xfs defaults 0 0\nUUID=a / xfs defaults 0 0\n"
                           "UUID=c /boot/efi vfat umask=0077 0 2\nUUID=a /mis\\040datos btrfs subvol=@d 0 0\n"
                           "tmpfs /tmp tmpfs rw 0 0\n/swap none swap sw 0 0\nLABEL=\"x\" /srv/ auto\nroto\n")
        self.assertEqual([(e["spec"], e["at"]) for e in got],
                         [("UUID=a", "/"), ("UUID=b", "/boot"), ("UUID=a", "/mis datos"), ("LABEL=x", "/srv"),
                          ("UUID=c", "/boot/efi")])
        self.assertEqual(got[2]["opts"], ["subvol=@d"])


class WhichOneItNames(Files):
    def setUp(self):
        super().setUp()
        raw = gpt([(coldfs.ESP_GUID, ONE, "EFI", 2048, 4095), (LINUX, TWO, "boot", 4096, 6143),
                   (LINUX, ONE, "root", 6144, 8191)])
        self.s = self.server(self.image([(0, raw), (2048 * 512, vfat(0x1234ABCD)), (4096 * 512, xfs(ONE, "boot")),
                                         (6144 * 512, xfs(TWO, "root"))]))

    def find(self, spec, kind="xfs"):
        return self.s.find({"spec": spec, "at": "/x", "type": kind, "opts": []}).part["n"]

    def test_by_each_name(self):
        for spec in (f"UUID={TWO}", "LABEL=root", f"PARTUUID={str(ONE).upper()}", "PARTLABEL=root", "/dev/sda3",
                     "/dev/nvme0n1p3", f"/dev/disk/by-uuid/{TWO}", "/dev/disk/by-partlabel/root"):
            with self.subTest(spec=spec):
                self.assertEqual(self.find(spec), 3)
        self.assertEqual(self.find("UUID=1234-abcd", "vfat"), 1)

    def test_one_that_is_not_here_is_said(self):
        for spec in ("UUID=otro", "/dev/sda13", "/dev/mapper/vg-root3", "LABEL="):
            with self.subTest(spec=spec), self.assertRaises(coldfs.ColdError):
                self.find(spec)

    def test_two_with_the_same_name_are_not_guessed(self):
        self.s.sources[1].what["label"] = "root"
        with self.assertRaises(coldfs.ColdError):
            self.find("LABEL=root")

    def test_what_was_not_read(self):
        self.assertEqual(self.s.left(), [2048 * 512, 4096 * 512, 6144 * 512])
        self.s._use(self.s.sources[2])
        self.assertEqual(self.s.left(), [2048 * 512, 4096 * 512])


class SeveralAsOne(Files):
    def tree(self, name, files):
        top = os.path.join(self.tmp, name)
        for path, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(top, path)), exist_ok=True)
            if text is None:
                os.makedirs(os.path.join(top, path), exist_ok=True)
            elif text.startswith("->"):
                os.symlink(text[2:], os.path.join(top, path))
            else:
                with open(os.path.join(top, path), "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
        return coldfs.Folder(top)

    def test_a_folder_reads_like_ext4(self):
        fs = self.tree("uno", {"etc/hostname": "maquina\n", "etc/enlace": "->hostname", "vacia": None})
        root = fs.inode(fs.root)
        self.assertEqual({n: t for n, (_i, t) in fs.listdir(root).items()}, {"etc": "dir", "vacia": "dir"})
        etc = fs.inode(fs.child(root, "etc"))
        host = fs.inode(fs.child(etc, "hostname"))
        self.assertEqual((fs.read(host), fs.read(host, 3), b"".join(fs.chunks(host, 2))), (b"maquina\n", b"maq",
                                                                                          b"maquina\n"))
        link = fs.inode(fs.child(etc, "enlace"))
        self.assertEqual(fs.target(link), b"hostname")
        with self.assertRaises(OSError):                        # el enlace no se sigue: lo resuelve quien llama
            fs.open(link)
        self.assertIsNone(fs.child(etc, "nada"))
        self.assertIsNone(fs.child(host, "nada"))

    def test_a_mount_covers_the_folder_it_is_on(self):
        root = self.tree("raiz", {"boot/debajo": "x", "etc/a": "a", "link": "->/boot/efi/EFI"})
        boot, esp = self.tree("boot", {"vmlinuz": "nucleo", "efi": None}), self.tree("esp", {"EFI/BOOT": None, "EFI/f": "f"})
        fs = coldfs.Joined(root)
        fs.join(fs.inode(fs.child(fs.inode(fs.root), "boot")), boot)
        at = fs.inode(fs.child(fs.inode(fs.root), "boot"))
        self.assertEqual(set(fs.listdir(at)), {"vmlinuz", "efi"})
        fs.join(fs.inode(fs.child(at, "efi")), esp)
        with mock.patch.object(verifydisk.coldfs, "Server"):
            disk = verifydisk.Disk.__new__(verifydisk.Disk)
        disk.fs = fs
        self.assertEqual(disk.read("/link/f"), b"f")
        self.assertEqual(disk.read("/boot/vmlinuz"), b"nucleo")
        self.assertIsNone(disk.read("/boot/debajo"))
        self.assertEqual(disk.read("/etc/a"), b"a")

    def test_an_ext4_disk_with_no_other_mounts_nothing(self):
        path = os.path.join(self.tmp, "gpt.img")
        with gzip.open(os.path.join(DATA, "disk-gpt.img.gz")) as src, open(path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        with mock.patch.object(coldfs.Mounts, "_enter", side_effect=AssertionError("no hacía falta montar")):
            disk = verifydisk.Disk(path)
            self.assertIsNotNone(disk.stat("/etc"))
            disk.close()


class Leftovers(unittest.TestCase):
    def test_the_empty_folders_of_a_reading_that_was_cut_are_removed(self):
        with tempfile.TemporaryDirectory() as top, mock.patch.object(coldfs.tempfile, "gettempdir", return_value=top):
            for name in ("old", "new", "used", "full"):
                os.makedirs(os.path.join(top, coldfs.WORK + name, "0"))
            open(os.path.join(top, coldfs.WORK + "full", "0", "x"), "w").close()
            os.mkdir(os.path.join(top, "otra"))
            os.symlink(os.path.join(top, "otra"), os.path.join(top, coldfs.WORK + "link"))
            fd = os.open(os.path.join(top, coldfs.WORK + "used"), os.O_RDONLY)
            self.assertTrue(coldfs._own_folder(fd))
            for name in (coldfs.WORK + "old", coldfs.WORK + "used", coldfs.WORK + "full", "otra"):
                os.utime(os.path.join(top, name), (1, 1))
            coldfs._sweep()
            os.close(fd)
            self.assertEqual(sorted(os.listdir(top)), sorted([coldfs.WORK + n for n in ("full", "link", "new", "used")] + ["otra"]))
            self.assertTrue(os.path.exists(os.path.join(top, coldfs.WORK + "full", "0", "x")))


class WithoutTheMeans(Files):
    def test_it_says_why_it_cannot(self):
        path = self.image([(0, xfs(ONE))])
        with mock.patch.object(coldfs.platform, "system", return_value="Darwin"), \
                self.assertRaises((coldfs.ColdError, ext4raw.NotExt4)) as e:
            verifydisk.Disk(path)
        self.assertIn("root", str(e.exception))


if __name__ == "__main__":
    unittest.main()

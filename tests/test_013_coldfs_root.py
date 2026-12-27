"""0.1.3 · `arx verify-disk` con XFS, btrfs, la partición EFI, LVM y RAID, montados de verdad por este núcleo.

Cada prueba hace una imagen pequeña con un sistema mínimo, la comprueba y mira que el disco no ha cambiado ni un byte, que
no queda nada montado ni ningún loop, y que lo que está en uso no se toca. Como root en Linux, con xfsprogs, btrfs-progs,
dosfstools, lvm2 y mdadm."""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import glob  # noqa: E402
import hashlib  # noqa: E402
import platform  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import coldfs, ext4raw, verifydisk  # noqa: E402
from test_013_coldfs import LINUX, ONE, TWO, gpt  # noqa: E402

MIB = 1 << 20
FOO = b"#!/bin/sh\necho foo\n"
ROOT = platform.system() == "Linux" and os.geteuid() == 0


def sh(*argv, **kw):
    return subprocess.run(argv, check=True, capture_output=True, text=True, **kw).stdout.strip()


def unmount(at):
    """Lo recién montado lo puede estar mirando otro (udev, el escritorio) un instante: se espera a que lo suelte."""
    end = time.monotonic() + 20
    while (r := subprocess.run(["umount", at], capture_output=True, text=True)).returncode:
        if "busy" not in r.stderr or time.monotonic() > end:
            raise AssertionError(r.stderr)
        time.sleep(0.2)


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while data := f.read(MIB):
            h.update(data)
    return h.hexdigest()


@unittest.skipUnless(ROOT, "root en Linux")
class Disks(unittest.TestCase):
    tools: tuple = ()

    def setUp(self):
        if missing := [t for t in self.tools if not shutil.which(t)]:
            self.skipTest("falta " + ", ".join(missing))
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.before = self.state()

    @staticmethod
    def state():
        with open("/proc/self/mountinfo", encoding="utf-8", newline="\n") as f:
            mounts = sorted(f.read().split("\n"))
        return mounts, sh("losetup", "-n", "-O", "NAME,BACK-FILE"), glob.glob(
            os.path.join(tempfile.gettempdir(), "arx-cold-*")), os.readlink("/proc/thread-self/ns/mnt")

    def left_as(self, before):
        """Todo como estaba. El núcleo suelta el loop él solo, un momento después de desmontar."""
        end = time.monotonic() + 20
        while (now := self.state()) != before and time.monotonic() < end:
            time.sleep(0.1)
        self.assertEqual(now, before)

    def file(self, name, mib):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as f:
            f.truncate(mib * MIB)
        return path

    def mounted(self, what, *options):
        at = tempfile.mkdtemp(dir=self.tmp)
        sh("mount", *options, what, at)
        self.addCleanup(subprocess.run, ["umount", "-l", at], capture_output=True)
        return at

    @staticmethod
    def fill(top, fstab):
        """Un sistema mínimo con un paquete, uno de sus ficheros cambiado y un enlace."""
        def put(path, data, mode=0o644):
            os.makedirs(os.path.dirname(top + path), exist_ok=True)
            with open(top + path, "wb") as f:
                f.write(data)
            os.chmod(top + path, mode)
        md5 = hashlib.md5(FOO).hexdigest()  # noqa: S324
        put("/etc/os-release", b'PRETTY_NAME="Prueba 1"\n')
        put("/etc/fstab", fstab.encode("ascii"))
        put("/usr/bin/foo", FOO, 0o755)
        put("/usr/bin/bar", b"otro contenido\n", 0o755)
        put("/var/lib/dpkg/status", b"Package: foo\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\n")
        put("/var/lib/dpkg/info/foo.md5sums", f"{md5}  usr/bin/foo\n{md5}  usr/bin/bar\n".encode("ascii"))
        put("/var/lib/dpkg/info/foo.list", b"/.\n/usr\n/usr/bin\n/usr/bin/foo\n/usr/bin/bar\n")
        os.symlink("usr/bin", top + "/bin")
        for d in ("/boot", "/home"):
            os.makedirs(top + d, exist_ok=True)

    def disk(self, parts, name="disco.img"):
        """Un disco GPT con esas imágenes de partición: (tipo, uuid, etiqueta, fichero)."""
        path, first, table, at = os.path.join(self.tmp, name), 2048, [], []
        for kind, u, label, src in parts:
            n = os.path.getsize(src) // 512
            table.append((kind, u, label, first, first + n - 1))
            at.append((src, first // 2048))
            first += n
        with open(path, "wb") as f:
            f.write(gpt(table))
            f.truncate(first * 512 + MIB)
        for src, mib in at:
            sh("dd", f"if={src}", f"of={path}", "bs=1M", f"seek={mib}", "conv=notrunc,sparse")
            os.unlink(src)
        return path

    def check(self, device, image=None):
        """Lo comprueba y devuelve el informe: el disco sigue igual y no queda nada."""
        image, state = image or device, self.state()
        was = digest(image)
        rep = verifydisk.verify(device)
        self.assertEqual(digest(image), was)
        self.left_as(state)
        self.assertEqual(rep["os"], "Prueba 1")
        self.assertEqual(rep["packages"]["changed"], [{"path": "/usr/bin/bar", "package": "foo"}])
        self.assertEqual(rep["packages"]["checked"], 2)
        return rep

    def loop(self, image):
        dev = sh("losetup", "-f", "--show", "-P", image)
        self.addCleanup(subprocess.run, ["losetup", "-d", dev], capture_output=True)
        subprocess.run(["udevadm", "settle"], capture_output=True)
        return dev


class Xfs(Disks):
    tools = ("mkfs.xfs", "mkfs.vfat")

    def image(self, dirty=False):
        root, boot, esp = self.file("root", 320), self.file("boot", 320), self.file("esp", 40)
        sh("mkfs.xfs", "-q", "-m", f"uuid={ONE}", root)
        sh("mkfs.xfs", "-q", "-L", "arranque", "-m", f"uuid={TWO}", boot)
        sh("mkfs.vfat", "-F", "32", "-i", "1234ABCD", esp)
        at = self.mounted(root)
        self.fill(at, f"UUID={ONE} / xfs defaults 0 0\nLABEL=arranque /boot xfs defaults 0 0\n"
                      "UUID=1234-ABCD /boot/efi vfat umask=0077 0 2\n")
        if dirty:                                                # se cortó: queda un diario por repasar
            unmount(at)
            at = self.mounted(root)
            with open(at + "/etc/despues", "wb") as f:
                f.write(b"x")
                os.fsync(f.fileno())
            sh("xfs_io", "-x", "-c", "shutdown -f", at)
        unmount(at)
        at = self.mounted(boot)
        os.mkdir(at + "/efi")
        with open(at + "/vmlinuz-1", "wb") as f:
            f.write(b"nucleo")
        unmount(at)
        at = self.mounted(esp)
        os.makedirs(at + "/EFI/BOOT")
        with open(at + "/EFI/BOOT/nota.txt", "wb") as f:
            f.write(b"efi")
        unmount(at)
        return self.disk([(coldfs.ESP_GUID, ONE, "EFI", esp), (LINUX, TWO, "boot", boot), (LINUX, ONE, "root", root)])

    def test_an_image_with_its_boot_and_its_esp(self):
        img = self.image()
        rep = self.check(img)
        self.assertEqual([(m["at"], m["type"]) for m in rep["mounted"]],
                         [("/", "xfs"), ("/boot", "xfs"), ("/boot/efi", "vfat")])
        self.assertEqual((rep["unread"], rep["other_filesystems"]), ([], []))
        disk = verifydisk.Disk(img)
        try:
            self.assertEqual(disk.read("/boot/vmlinuz-1"), b"nucleo")
            self.assertEqual(disk.read("/boot/efi/EFI/BOOT/nota.txt"), b"efi")
            self.assertEqual(disk.read("/bin/foo"), FOO)
        finally:
            disk.close()

    def test_a_device_with_partitions(self):
        img = self.image()
        rep = self.check(self.loop(img), img)
        self.assertEqual([m["at"] for m in rep["mounted"]], ["/", "/boot", "/boot/efi"])

    def test_a_pending_journal_is_not_replayed(self):
        self.check(self.image(dirty=True))

    def test_one_in_use_is_left_alone(self):
        img = self.image()
        dev = self.loop(img)
        self.mounted(dev + "p3", "-o", "ro,norecovery")
        for path in (dev, dev + "p3"):
            with self.subTest(path=path[len(dev):]), self.assertRaises(ext4raw.NotExt4) as e:
                verifydisk.verify(path)
            self.assertIn("en uso", str(e.exception))

    def test_the_folder_is_private_and_nothing_runs_from_it(self):
        self.addCleanup(self.left_as, self.before)
        server = coldfs.Server(self.image())
        try:
            fs = next(fs for _src, fs in server.roots() if os.path.isdir(fs.top + "/usr"))
            with open("/proc/thread-self/mountinfo", encoding="utf-8", newline="\n") as f:
                line = next(ln for ln in f if f" {fs.top} " in ln)
            self.assertTrue({"ro", "nosuid", "nodev", "noexec"} <= set(line.split()[5].split(",")))
            self.assertNotIn("shared:", line)
            self.assertEqual(os.stat(os.path.dirname(fs.top)).st_mode & 0o777, 0o700)
            with open("/proc/1/mountinfo", encoding="utf-8", newline="\n") as f:
                self.assertNotIn(fs.top, f.read())
            with self.assertRaises(PermissionError):
                subprocess.run([fs.top + "/usr/bin/foo"], check=False)
            with self.assertRaises(OSError):
                open(fs.top + "/nuevo", "wb").close()
            self.assertNotEqual(0, ctypes.CDLL(None).mount(None, os.fsencode(fs.top), None, 0x20, None))   # remount,rw
        finally:
            server.close()


class Btrfs(Disks):
    tools = ("mkfs.btrfs", "btrfs")

    def image(self, copy=False):
        path = self.file("raiz", 256)
        sh("mkfs.btrfs", "-q", "-U", str(ONE), path)
        at = self.mounted(path)
        for sub in ("@", "@home"):
            sh("btrfs", "subvolume", "create", f"{at}/{sub}")
        self.fill(at + "/@", f"UUID={ONE} / btrfs defaults,subvol=@ 0 0\nUUID={ONE} /home btrfs subvol=/@home 0 0\n")
        os.makedirs(at + "/@home/ana/.ssh")
        with open(at + "/@home/ana/.ssh/authorized_keys", "wb") as f:
            f.write(b"ssh-ed25519 AAAA ana@casa\n")
        with open(at + "/@/etc/passwd", "wb") as f:
            f.write(b"ana:x:1000:1000::/home/ana:/bin/sh\n")
        sh("sync")
        if copy:                                                 # tal como estaba en marcha, con su diario por repasar
            with open(at + "/@/etc/despues", "wb") as f:
                f.write(b"x")
                os.fsync(f.fileno())
            shutil.copyfile(path, path + ".copia")
        unmount(at)
        return path + ".copia" if copy else path

    def test_the_root_and_the_home_are_subvolumes(self):
        rep = self.check(self.disk([(LINUX, ONE, "root", self.image())]))
        self.assertEqual([(m["at"], m["type"]) for m in rep["mounted"]], [("/", "btrfs"), ("/home", "btrfs")])
        self.assertEqual(rep["persistence"]["keys"],
                         [{"file": "/home/ana/.ssh/authorized_keys", "count": 1, "comments": ["ana@casa"]}])
        self.assertEqual((rep["unread"], rep["other_filesystems"]), ([], []))

    def test_a_pending_journal_is_not_replayed(self):
        self.check(self.image(copy=True))

    def test_one_over_two_disks(self):
        devs = [self.loop(self.file(n, 256)) for n in ("a", "b")]
        sh("mkfs.btrfs", "-q", "-d", "raid1", "-m", "raid1", *devs)
        at = self.mounted(devs[0])
        self.fill(at, "/dev/sda / btrfs defaults 0 0\n")
        unmount(at)
        subprocess.run(["btrfs", "device", "scan", "--forget"], capture_output=True)
        with self.subTest("los dos en un disco"):
            both = self.disk([(LINUX, u, "", os.path.join(self.tmp, n)) for u, n in ((ONE, "a"), (TWO, "b"))])
            self.check(both)


class Volumes(Disks):
    def fs(self, dev, kind):
        sh(f"mkfs.{kind}", "-q", dev)
        at = self.mounted(dev)
        self.fill(at, "/dev/mapper/arxprueba-raiz / auto defaults 0 0\n")
        unmount(at)


class Lvm(Volumes):
    tools = ("vgcreate", "lvcreate", "mkfs.xfs")

    def test_the_root_is_an_active_volume(self):
        img = self.disk([(LINUX, ONE, "pv", self.file("pv", 420))])
        dev = self.loop(img)
        sh("vgcreate", "-q", "arxprueba", dev + "p1")
        self.addCleanup(subprocess.run, ["vgchange", "-q", "-an", "arxprueba"], capture_output=True)
        sh("lvcreate", "-q", "-y", "-l", "100%FREE", "-n", "raiz", "arxprueba")
        for kind, how in (("xfs", ("-f",)), ("ext4", ("-F",))):
            with self.subTest(kind=kind):
                sh(f"mkfs.{kind}", "-q", *how, "/dev/arxprueba/raiz")
                at = self.mounted("/dev/arxprueba/raiz")
                self.fill(at, "/dev/mapper/arxprueba-raiz / auto defaults 0 0\n")
                unmount(at)
                self.check(dev, img)
                self.check("/dev/mapper/arxprueba-raiz", img)
        sh("vgchange", "-q", "-an", "arxprueba")
        with self.assertRaises(ext4raw.NotExt4) as e:
            verifydisk.verify(dev)
        self.assertIn("vgchange -ay", str(e.exception))


class Raid(Volumes):
    tools = ("mdadm", "mkfs.xfs")

    def test_the_root_is_an_active_array(self):
        imgs = [self.file(n, 330) for n in ("a", "b")]
        devs = [self.loop(i) for i in imgs]
        name = "/dev/md/arxprueba"
        sh("mdadm", "--create", name, "--run", "--level=1", "--raid-devices=2", "--metadata=1.2", "--assume-clean",
           "--homehost=any", *devs)
        self.addCleanup(subprocess.run, ["mdadm", "--stop", name], capture_output=True)
        self.fs(name, "xfs")
        # udev looks at the new file system with the array open: while it does, mdadm does not make it read-only
        for left in range(20, -1, -1):
            subprocess.run(["udevadm", "settle", "--timeout=10"], capture_output=True)
            r = subprocess.run(["mdadm", "--readonly", name], capture_output=True, text=True)
            if r.returncode == 0:
                break
            time.sleep(0.5 if left else 0)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.check(devs[0], imgs[0])
        self.check(name, imgs[0])
        sh("mdadm", "--stop", name)
        with self.assertRaises(ext4raw.NotExt4) as e:
            verifydisk.verify(devs[0])
        self.assertIn("mdadm --assemble", str(e.exception))


if __name__ == "__main__":
    unittest.main()

"""rc10 · `arx verify-disk`: el disco de un servidor comprobado en frío, desde fuera de él. La imagen (GPT, ext4 en la
primera partición) se hizo en Debian 13 con una base dpkg mínima y trampas: un binario troyanizado, un fichero
desviado por otro paquete, un conffile editado, ld.so.preload, cron y una unidad ajenos, un módulo y un PAM ajenos, un
SUID ajeno, un crontab de cuenta y una llave SSH; /bin y /lib enlazan a /usr (usrmerge) y la lista de paquetes usa las
rutas viejas.  Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import gzip  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import verifydisk  # noqa: E402

DATA = os.path.join(os.path.dirname(__file__), "data", "ext4")


class VerifyDisk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.img = os.path.join(cls.tmp, "disk.img")
        with gzip.open(os.path.join(DATA, "disk-gpt.img.gz")) as src, open(cls.img, "wb") as dst:
            shutil.copyfileobj(src, dst)
        cls.rep = verifydisk.verify(cls.img)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_finds_the_partition_and_the_system(self):
        self.assertEqual(self.rep["offset"], 2048 * 512)
        self.assertEqual(self.rep["os"], "Test Linux 1")

    def test_packages(self):
        pk = self.rep["packages"]
        self.assertEqual(pk["manager"], "dpkg")
        # el troyano sí; el conffile editado y el fichero que otro paquete desvió, no
        self.assertEqual(pk["changed"], [{"path": "/usr/bin/foo", "package": "foo"}])
        self.assertEqual(pk["checked"], 5)

    def test_persistence(self):
        p = self.rep["persistence"]
        self.assertEqual(p["preload"], "/usr/lib/libhide.so")
        self.assertEqual(p["modules"], ["/usr/lib/modules/6.1.0/extra/evil.ko"])      # ok.ko es de foo (/lib/…)
        self.assertEqual(p["pam"], ["/usr/lib/x86_64-linux-gnu/security/pam_evil.so"])
        self.assertEqual(p["suid"], ["/usr/bin/sushi"])                                # passwd es de foo
        self.assertIn("/etc/cron.d/evil", p["unowned"])
        self.assertNotIn("/etc/cron.d/foo", p["unowned"])
        self.assertIn("/etc/systemd/system/evil.service", p["unowned"])
        self.assertEqual(p["crontabs"], ["/var/spool/cron/crontabs/alice"])
        self.assertEqual(p["keys"], [{"file": "/root/.ssh/authorized_keys", "count": 1, "comments": ["attacker@evil"]}])

    def test_report_and_exit_code(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = verifydisk.run(self.img)
        self.assertEqual(rc, 1)
        text = out.getvalue()
        for s in ("/usr/bin/foo", "libhide", "evil.ko", "sushi", "pam_evil", "attacker@evil"):
            self.assertIn(s, text)

    def test_manifest(self):
        disk = verifydisk.Disk(self.img)
        try:
            man = {"host": "srv", "at": 1, "files": {
                "/usr/bin/foo": hashlib.sha256(b"foo-v1\n").hexdigest(),          # el sano: ahora es el troyano
                "/usr/bin/passwd": hashlib.sha256(b"p").hexdigest(),
                "/usr/bin/gone": "00" * 32}}
            got = verifydisk.compare_manifest(disk, man)
        finally:
            disk.close()
        self.assertEqual(got["changed"], ["/usr/bin/foo"])
        self.assertEqual(got["missing"], ["/usr/bin/gone"])
        self.assertIn("/usr/bin/sushi", got["new"])

    def test_manifest_of_a_mount_that_was_not_read(self):
        disk = verifydisk.Disk(self.img)
        try:
            got = verifydisk.compare_manifest(disk, {"files": {"/boot/efi/EFI/a.efi": "00" * 32,
                                                               "/boot/efi2": "00" * 32}},
                                              [{"at": "/boot/efi", "type": "vfat", "why": "in use"}])
        finally:
            disk.close()
        self.assertEqual((got["unread"], got["missing"]), (["/boot/efi/EFI/a.efi"], ["/boot/efi2"]))
        rep = {**self.rep, "manifest": got}
        self.assertEqual(verifydisk.findings_count(rep), verifydisk.findings_count(self.rep) + 2)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            verifydisk.print_report(rep)
        self.assertNotIn("a.efi", out.getvalue())

    def test_the_same_in_several_images_is_one_line(self):
        rows = [{"id": "x", "image": f"/boot/initrd.img-{n}", "text": "usr/bin/mine"} for n in (1, 2)]
        got = verifydisk._by_image([*rows, {"id": "y", "image": "/boot/initrd.img-1", "text": "other"}])
        self.assertEqual(got, ["/boot/initrd.img-1, /boot/initrd.img-2 → usr/bin/mine", "/boot/initrd.img-1 → other"])

    def test_symlinks_resolve_inside_the_image(self):
        disk = verifydisk.Disk(self.img)
        try:
            self.assertEqual(disk.top, {"/bin": "/usr/bin", "/lib": "/usr/lib", "/sbin": "/usr/sbin"})
            self.assertEqual(disk.read("/bin/foo"), b"foo-TROJAN\n")                     # /bin → usr/bin
            self.assertEqual(disk.canon("/lib/modules/x"), "/usr/lib/modules/x")
            st = disk.stat("/etc/systemd/system/multi-user.target.wants/evil.service", follow=True)
            self.assertIsNotNone(st)                                                      # enlace absoluto: dentro
        finally:
            disk.close()

    def test_make_manifest_with_given_readers(self):
        files = {"/usr/bin/a": b"A", "/etc/passwd": b"root:x:0:0"}
        man = verifydisk.make_manifest(read_fn=files.get,
                                       list_fn=lambda top: [p for p in files if p == top or p.startswith(top + "/")])
        self.assertEqual(man["files"]["/usr/bin/a"], hashlib.sha256(b"A").hexdigest())
        self.assertEqual(set(man["files"]), set(files))
        json.dumps(man)

    def test_not_a_linux_disk(self):
        bad = os.path.join(self.tmp, "zero.img")
        with open(bad, "wb") as f:
            f.write(b"\0" * 65536)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(verifydisk.run(bad), 2)


if __name__ == "__main__":
    unittest.main()

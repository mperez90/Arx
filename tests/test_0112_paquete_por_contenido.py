"""Arx 0.1.2: Arx recognises its package by what it says inside (the Package field of a .deb's control, the NAME of an
.rpm's header), whatever the file is called: an authorised package named arx.deb is Arx's; one named arx_1.0_all.deb
that is another package is not.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from arx.modules import rpmdb, selfprotect  # noqa: E402
from arx.modules import upgrade_permit as up  # noqa: E402
from test_0112_lim_confianza_manifiestos import make_deb  # noqa: E402
from test_040_rpmdb import header  # noqa: E402


def rpm_bytes(name: str) -> bytes:
    lead = b"\xed\xab\xee\xdb" + bytes(92)
    sig = header({})
    main = header({1000: (rpmdb.STRING, name), 1001: (rpmdb.STRING, "0.1.2"), 1002: (rpmdb.STRING, "1")})
    marked = lambda h: b"\x8e\xad\xe8\x01\0\0\0\0" + h   # noqa: E731
    s = marked(sig)
    return lead + s + bytes(-len(s) % 8) + marked(main)


class APackageIsKnownByWhatItSaysInside(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        selfprotect._pkg_memo.forget()
        self.addCleanup(selfprotect._pkg_memo.forget)

    def put(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_a_deb_whatever_its_name(self):
        self.assertTrue(selfprotect.arx_package_file(self.put("arx.deb", make_deb("arx", "0.1.2", "all", {}))))
        self.assertTrue(selfprotect.arx_package_file(self.put("paquete.deb", make_deb("arx", "0.1.2", "all", {}))))
        self.assertFalse(selfprotect.arx_package_file(self.put("arx_0.1.2_all.deb",
                                                               make_deb("arxtools", "1.0", "all", {}))))
        self.assertFalse(selfprotect.arx_package_file(self.put("arx_0.1.3_all.deb", b"!<arch>\nno es un deb\n")))

    def test_an_rpm_whatever_its_name(self):
        self.assertTrue(selfprotect.arx_package_file(self.put("arx.rpm", rpm_bytes("arx"))))
        self.assertTrue(selfprotect.arx_package_file(self.put("x.rpm", rpm_bytes("arx"))))
        self.assertFalse(selfprotect.arx_package_file(self.put("arx-0.1.2-1.noarch.rpm", rpm_bytes("arx-extras"))))

    def test_the_extension_does_not_matter_either(self):
        self.assertTrue(selfprotect.arx_package_file(self.put("descarga", make_deb("arx", "0.1.2", "all", {}))))
        self.assertTrue(selfprotect.arx_package_file(self.put("descarga.rpm", make_deb("arx", "0.1.2", "all", {}))))
        self.assertTrue(selfprotect.arx_package_file(self.put("descarga2", rpm_bytes("arx"))))
        self.assertEqual(selfprotect.package_name(self.put("notas.txt", b"arx")), "")

    def test_only_package_files_by_an_absolute_path(self):
        self.assertFalse(selfprotect.arx_package_file("arx.deb"))
        os.mkdir(os.path.join(self.d, "dir.deb"))
        self.assertFalse(selfprotect.arx_package_file(os.path.join(self.d, "dir.deb")))

    def test_what_was_read_is_remembered_until_the_file_changes(self):
        p = self.put("arx.deb", make_deb("arx", "0.1.2", "all", {}))
        self.assertTrue(selfprotect.arx_package_file(p))
        self.put("arx.deb", make_deb("otro", "0.1.2", "all", {"x": b"otro tamano"}))
        self.assertFalse(selfprotect.arx_package_file(p))


class APackageManagerNamesArxsPackage(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        selfprotect._pkg_memo.forget()
        self.addCleanup(selfprotect._pkg_memo.forget)
        self.addCleanup(up.forget_snapshots)

    def put(self, name, package="arx"):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(make_deb(package, "9.0", "all", {}))
        return p

    def proc(self, *argv):
        proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, proc, True)
        os.makedirs(os.path.join(proc, "42", "fd"))
        os.symlink(self.d, os.path.join(proc, "42", "cwd"))
        with open(os.path.join(proc, "42", "cmdline"), "wb") as f:
            f.write(b"\0".join(a.encode() for a in argv) + b"\0")
        return proc

    def manager(self, *argv):
        return selfprotect.package_manager(self.proc(*argv))

    def targets(self, *argv, strict=True):
        """Los ficheros de los que se leyó la versión que se instala."""
        read = []

        def run(cmd, **kw):
            read.append(up.snap_of(cmd[2]).orig)
            return subprocess.CompletedProcess(cmd, 0, stdout="9.0\n", stderr="")
        with mock.patch.object(up, "_real_manager", lambda *a, **k: True):
            up.transaction_targets(self.proc(*argv), run=run, strict=strict)
        return read

    def test_a_package_file_whatever_its_name(self):
        for name in ("paquete.deb", "descarga", "con espacio.deb"):
            p = self.put(name)
            for arg in (p, name, "./" + name):
                self.assertEqual(self.manager("dpkg", "-i", arg), 42, arg)
                self.assertEqual(self.targets("dpkg", "-i", arg), [p], arg)
        self.assertEqual(self.manager("apt", "install", "./paquete.deb"), 42)

    def test_through_a_link_and_from_a_folder_as_apt_does_with_many(self):
        p = self.put("cache/paquete.deb")
        os.makedirs(os.path.join(self.d, "tx", "dentro"))
        os.symlink(p, os.path.join(self.d, "tx", "dentro", "000-x.deb"))
        os.symlink("..", os.path.join(self.d, "tx", "dentro", "vuelta"))
        for argv in (("--unpack", "tx/dentro/000-x.deb"), ("--unpack", "--recursive", os.path.join(self.d, "tx")),
                     ("-iR", "tx")):
            self.assertEqual(self.manager("/usr/bin/dpkg", *argv), 42, argv)
            self.assertEqual(self.targets("/usr/bin/dpkg", *argv), [p], argv)
        self.assertIsNone(self.manager("/usr/bin/dpkg", "-i", "tx"), "sin -R, una carpeta no es un paquete")

    def test_a_file_named_as_arxs_that_is_another_package_does_not_count(self):
        p = self.put("arx_9.9.9_all.deb", "arxtools")
        for arg in (p, "arx_9.9.9_all.deb"):
            self.assertIsNone(self.manager("/usr/bin/dpkg", "-i", arg), arg)
            self.assertEqual(self.targets("/usr/bin/dpkg", "-i", arg), [])
        # con el de Arx al lado, sí; y uno que ya no está cuenta por su nombre
        self.assertEqual(self.manager("/usr/bin/dpkg", "-i", p, self.put("otro.deb")), 42)
        self.assertEqual(self.manager("/usr/bin/dpkg", "-i", "/no/esta/arx_0.1.3_all.deb"), 42)

    def test_a_package_that_is_removed_is_a_name_not_a_file(self):
        self.put("vim")
        self.assertIsNone(self.manager("/usr/bin/dpkg", "--purge", "vim"))
        self.assertIsNone(self.manager("/usr/bin/apt", "install", "vim"))
        self.put("arx", "vim")
        self.assertEqual(self.manager("/usr/bin/dpkg", "--purge", "arx"), 42)

    def test_what_does_not_fit_is_not_let_through(self):
        os.makedirs(os.path.join(self.d, "muchas"))
        for i in range(4):
            os.mkdir(os.path.join(self.d, "muchas", str(i)))
        with mock.patch.object(selfprotect, "ORDER_DIRS", 3), self.assertRaises(ValueError):
            self.targets("/usr/bin/dpkg", "-iR", "muchas")
        with mock.patch.object(selfprotect, "ORDER_ARGS", 3), self.assertRaises(ValueError):
            self.targets("/usr/bin/dpkg", "-i", "a.deb", "b.deb", "c.deb")

    def test_with_its_architecture_as_apt_gives_it_to_dpkg(self):
        for name in ("arx", "arx:amd64", "arx:all"):
            self.assertEqual(self.manager("/usr/bin/dpkg", "--status-fd", "23", "--purge", name), 42, name)
        for name in ("arxtools:amd64", "libarx:amd64", "notarx"):
            self.assertIsNone(self.manager("/usr/bin/dpkg", "--status-fd", "23", "--purge", name), name)


if __name__ == "__main__":
    unittest.main()

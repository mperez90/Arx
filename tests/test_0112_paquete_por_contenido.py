"""Arx 0.1.2: Arx recognises its package by what it says inside (the Package field of a .deb's control, the NAME of an
.rpm's header), whatever the file is called: an authorised package named arx.deb is Arx's; one named arx_1.0_all.deb
that is another package is not.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from arx.modules import rpmdb, selfprotect  # noqa: E402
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

    def test_only_package_files_by_an_absolute_path(self):
        self.assertFalse(selfprotect.arx_package_file("arx.deb"))
        self.assertFalse(selfprotect.arx_package_file(self.put("arx.tar", make_deb("arx", "0.1.2", "all", {}))))
        os.mkdir(os.path.join(self.d, "dir.deb"))
        self.assertFalse(selfprotect.arx_package_file(os.path.join(self.d, "dir.deb")))

    def test_what_was_read_is_remembered_until_the_file_changes(self):
        p = self.put("arx.deb", make_deb("arx", "0.1.2", "all", {}))
        self.assertTrue(selfprotect.arx_package_file(p))
        self.put("arx.deb", make_deb("otro", "0.1.2", "all", {"x": b"otro tamano"}))
        self.assertFalse(selfprotect.arx_package_file(p))


class APackageManagerNamesArxsPackage(unittest.TestCase):
    def manager(self, *argv):
        proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, proc, True)
        os.makedirs(os.path.join(proc, "42", "fd"))
        with open(os.path.join(proc, "42", "cmdline"), "wb") as f:
            f.write(b"\0".join(a.encode() for a in argv) + b"\0")
        return selfprotect.package_manager(proc)

    def test_with_its_architecture_as_apt_gives_it_to_dpkg(self):
        for name in ("arx", "arx:amd64", "arx:all"):
            self.assertEqual(self.manager("/usr/bin/dpkg", "--status-fd", "23", "--purge", name), 42, name)
        for name in ("arxtools:amd64", "libarx:amd64", "notarx"):
            self.assertIsNone(self.manager("/usr/bin/dpkg", "--status-fd", "23", "--purge", name), name)


if __name__ == "__main__":
    unittest.main()

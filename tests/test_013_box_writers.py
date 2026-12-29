"""0.1.3 (B79) · lo que escribe en su propia raíz un programa que venía con su contenedor, y lo que se dice de un programa que
instaló el gestor de paquetes de dentro.
Corre con:  python -m unittest discover -s tests
"""
import os
import sys
import time
import unittest
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from test_010_container_drift import DOCKER_CG, _FakeProc  # noqa: E402

from arx.modules import boxpkg, containers, fusefence, ransomware, sensors  # noqa: E402

LOOK = fusefence.look
APK, WRITTEN = "/sbin/apk", "/etc/ca-certificates.conf"


def _look(name, dfd, pid=None, base=None):
    """Sin O_PATH (no es Linux), también con descriptor para un fichero, como en Linux."""
    fd, st, to = LOOK(name, dfd, pid, base)
    return (os.open(name, os.O_RDONLY, dir_fd=dfd) if fd is None and to is None else fd), st, to


class InItsContainer(_FakeProc):
    """/proc/7 es apk, de la imagen, en un contenedor de docker cuya carpeta /srv es del host."""

    def setUp(self):
        super().setUp()
        self.root = f"{self.proc}/7/root"
        self.ps(7, APK, DOCKER_CG, ppid=1, nspid="7 1")
        for name in (APK, WRITTEN, "/srv/etc/host.conf", "/opt/tool"):
            os.makedirs(os.path.dirname(self.root + name), exist_ok=True)
            with open(self.root + name, "w") as f:
                f.write(name)
        self.exe(APK)
        self.outside = {os.stat(f"{self.root}/srv/etc{x}").st_ino for x in ("", "/host.conf")}
        real = os.readlink
        for where, name, new in (
                (fusefence, "look", LOOK if getattr(os, "O_PATH", 0) else _look),
                (fusefence, "PROC", self.proc),
                (fusefence, "fd_risky", lambda fd, pid=None: False),
                (fusefence, "mnt_id", lambda fd, proc=None: 2 if os.fstat(fd).st_ino in self.outside else 1),
                (containers, "verify", lambda pid, box, *a: box),
                (containers, "own_root", lambda: ""),
                (os, "readlink", lambda p, *a, **k: self.name if p == f"{self.proc}/7/exe" else real(p, *a, **k))):
            p = mock.patch.object(where, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.w = ransomware.Watch.__new__(ransomware.Watch)

    def exe(self, name):
        """El enlace lleva al fichero de verdad y se lee como el nombre de dentro."""
        self.name = name
        os.unlink(f"{self.proc}/7/exe")
        os.symlink(self.root + name, f"{self.proc}/7/exe")

    def test_the_package_manager_of_the_image_in_its_own_root(self):
        self.assertTrue(self.w._of_its_box(7, WRITTEN))

    def test_a_file_that_is_already_gone_counts_by_its_folder(self):
        self.assertTrue(self.w._of_its_box(7, "/etc/.apk.b1a3"))
        self.assertFalse(self.w._of_its_box(7, "/srv/etc/.apk.b1a3"))
        self.assertFalse(self.w._of_its_box(7, "/no-such-folder/x"))

    def test_a_folder_or_a_file_of_the_host_is_as_always(self):
        self.assertFalse(self.w._of_its_box(7, "/srv/etc/host.conf"))
        self.outside = {os.stat(self.root + WRITTEN).st_ino}
        self.assertFalse(self.w._of_its_box(7, WRITTEN))

    def test_a_program_that_appeared_later_is_as_always(self):
        self.drop("/opt/tool")
        self.exe("/opt/tool")
        self.assertFalse(self.w._of_its_box(7, WRITTEN))

    def test_the_image_program_changed_inside_is_as_always(self):
        self.drop(APK)
        self.assertFalse(self.w._of_its_box(7, WRITTEN))

    def test_the_name_has_to_be_the_file_that_runs(self):
        self.name = "/opt/tool"
        self.assertFalse(self.w._of_its_box(7, WRITTEN))
        os.rename(f"{self.root}/sbin", f"{self.root}/usr-sbin")
        os.symlink("usr-sbin", f"{self.root}/sbin")
        self.name = APK
        self.assertFalse(self.w._of_its_box(7, WRITTEN))

    def test_without_a_layer_or_a_container_it_is_not_known(self):
        with mock.patch.object(containers, "layers", lambda pid, box: (None, "x")):
            self.assertFalse(self.w._of_its_box(7, WRITTEN))
        with open(f"{self.proc}/7/cgroup", "w") as f:
            f.write("0::/system.slice/x.service\n")
        self.w._box_cache.clear()
        self.assertFalse(self.w._of_its_box(7, WRITTEN))

    def test_in_a_system_container_it_is_the_one_of_a_package(self):
        with open(f"{self.proc}/7/cgroup", "w") as f:
            f.write("0::/lxc.payload.web1/init.scope\n")
        with mock.patch.object(boxpkg, "package_of", lambda pid, exe, ident=None, near=None: None):
            self.assertFalse(self.w._of_its_box(7, WRITTEN))
        self.w._box_cache.clear()
        with mock.patch.object(boxpkg, "package_of", lambda pid, exe, ident=None, near=None: "apk-tools"):
            self.assertTrue(self.w._of_its_box(7, WRITTEN))

    def test_what_is_not_proven_is_asked_again(self):
        with mock.patch.object(boxpkg, "came_with_its_box", lambda pid, exe: False):
            self.assertFalse(self.w._of_its_box(7, WRITTEN))
        now = time.monotonic()
        with mock.patch.object(ransomware.time, "monotonic", lambda: now + 6):
            self.assertTrue(self.w._of_its_box(7, WRITTEN))

    def test_destroyed_content_counts_whoever_writes_it(self):
        w = ransomware.Watch.__new__(ransomware.Watch)
        w._package_says_changed = lambda p: False
        with mock.patch.object(ransomware, "destroyed_system", lambda p, head=None: True), \
                mock.patch.object(w, "_of_its_box", side_effect=AssertionError("no se pregunta")):
            w.tracker = mock.Mock(now=lambda: 1.0, flagged={})
            w._system_hits = {}
            self.assertIsNone(w._system_hit(7, "/etc/a"))
            self.assertEqual(len(w._system_hits[7]), 1)


class InstalledInside(_FakeProc):
    def setUp(self):
        super().setUp()
        self.drop("/usr/bin/curl")
        self.ps(100, "/bin/sh", DOCKER_CG, ppid=1, nspid="100 1")
        self.ps(102, "/usr/bin/curl", DOCKER_CG, ppid=100, nspid="102 8")

    def one(self, package, extra=None):
        with mock.patch.object(boxpkg, "package_of", lambda pid, exe, *a, **k: package):
            found = sensors.detect_container_drift(proc_root=self.proc, extra=extra)
        self.assertEqual(len(found), 1)
        return found[0]

    def test_it_says_the_package_and_keeps_its_severity(self):
        f = self.one("curl")
        self.assertIn("de su paquete curl", f["why"])
        self.assertEqual(f["sev"], "high")
        self.assertNotIn("dropper", f["why"])

    def test_without_a_package_it_is_as_always(self):
        self.assertIn("dropper", self.one(None)["why"])

    def test_one_that_already_ended_is_asked_in_its_container(self):
        [d] = [x for x in sensors.container_processes(self.proc) if x["drift"]]
        gone = {**d, "pid": 999, "exe": "/usr/bin/wget"}
        with mock.patch.object(boxpkg, "package_of", lambda pid, exe, *a, **k: "wget" if pid in (100, 102) else None):
            f = [x for x in sensors.detect_container_drift(proc_root=self.proc, extra=[gone])
                 if x["target"]["exe"] == "/usr/bin/wget"][0]
        self.assertIn("de su paquete wget", f["why"])


if __name__ == "__main__":
    unittest.main()

"""Revisión 0.1.2 · gatefix3: arx-gate no lanza procesos, nunca.

Un hijo del gate que abre un fichero que el gate retiene, o que se queda a medias mientras el gate muere, es como se
colgaba; y cada proceso es superficie. Lo que antes lanzaba (`zpool status` para los discos de ZFS, `dpkg-query -S`
para saber si un programa es de un paquete) ahora no: los discos de ZFS se los pasa el guardián por su canal, y el
dueño de un programa sale de las listas de dpkg leídas en Python. Y una red de seguridad: crear un proceso desde el gate
falla con EPERM y se dice. El lab (lab/gate-restart-lab.sh) mira que el gate no tenga ningún hijo, también al cargar un
módulo.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-gatefix3-")
__import__("atexit").register(shutil.rmtree, _TMP, True)
os.environ["ARX_STATE_DIR"] = os.path.join(_TMP, "state")
os.environ["ARX_CONFIG_DIR"] = os.path.join(_TMP, "cfg")
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

from arx.modules import kcover, kguard, pkgdb, selfprotect  # noqa: E402

ZFS_MOUNTINFO = ("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                 "40 22 0:52 / /tank rw,noatime - zfs tank rw,xattr\n")


class NeverAProcess(unittest.TestCase):
    def test_the_gate_refuses_every_way_to_start_a_process_and_says_where(self):
        """En otro intérprete (la red de seguridad cambia subprocess y os para todo el proceso)."""
        code = """
import os, subprocess, sys
sys.path.insert(0, %r)
os.environ["ARX_LANG"] = "en"
from arx.modules import gate, pkgdb
gate._forbid_processes()
assert pkgdb.NO_PROCESSES
def run():
    subprocess.run(["true"])
for attempt in (run, run,
                lambda: os.fork(),
                lambda: os.system("true"),
                lambda: os.posix_spawn("/bin/true", ["true"], dict(os.environ))):
    try:
        attempt()
        print("RAN")
    except PermissionError:
        print("REFUSED")
""" % SRC
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual([x for x in lines if x in ("RAN", "REFUSED")], ["REFUSED"] * 5)
        notes = [x for x in lines if "never runs processes" in x]
        self.assertEqual(len(notes), 4, notes)            # una vez por sitio: los dos subprocess.run son la misma línea
        self.assertIn("<string>:", notes[0])

    def test_zfs_disks_come_from_the_guard_not_from_zpool(self):
        with mock.patch.object(kguard, "_zfs_devices", side_effect=AssertionError("zpool desde el gate")), \
                mock.patch.object(kguard, "_rdev", lambda path: (8, 16) if path == "/dev/sdb" else None), \
                mock.patch.object(kguard, "_btrfs_devices", lambda sys_root: []):
            got = kguard.mounted_devs(ZFS_MOUNTINFO, sys_root=_TMP, swaps="Filename\n", zfs_devices=["/dev/sdb"])
        self.assertIn(kguard.kernel_dev(8, 16) | kguard.DEV_BLK << 32, got)
        self.assertTrue(kguard.zfs_mounted(ZFS_MOUNTINFO))
        self.assertFalse(kguard.zfs_mounted("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"))

    def test_the_gate_takes_the_zfs_disks_from_the_guard_state(self):
        k = selfprotect.Keeper({})
        k._kc_at = {"mounted": 123.0}
        k.maps = None
        with mock.patch.object(k, "_session_maps", lambda: None):
            k.set_kernel_state([], [], zfs=["/dev/sdb", "/dev/disk/by-id/ata-X", "../etc/passwd", 7, "/dev/x\0y"])
        self.assertEqual(k.zfs_devices, ["/dev/disk/by-id/ata-X", "/dev/sdb"])
        self.assertEqual(k._kc_at["mounted"], -1e9)        # se vuelven a mirar los montados en la vuelta siguiente

    def test_the_guard_sends_the_zfs_disks(self):
        sent = []
        saved = dict(kcover._state)
        self.addCleanup(lambda: (kcover._state.clear(), kcover._state.update(saved)))
        kcover._state.update(admins=None, sent=None, sent_at=None)
        from arx.modules import privwatch
        with mock.patch.object(privwatch, "kernel_state", lambda: {"sessions": [], "marked": [], "fcaps": []}), \
                mock.patch.object(kguard, "zfs_mounted", lambda mountinfo=None: True), \
                mock.patch.object(kguard, "_zfs_devices", lambda: ["/dev/sdb"]), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: sent.append(req) or {"ok": True}):
            kcover._send_state(100.0)
        self.assertEqual(sent[0]["zfs"], ["/dev/sdb"])


class OwnersWithoutDpkgQuery(unittest.TestCase):
    """En el gate, el dueño de un programa sale de /var/lib/dpkg/info/*.list (sin `dpkg-query -S`)."""

    def setUp(self):
        self.info = tempfile.mkdtemp(dir=_TMP)
        for name, files in (("coreutils.list", ["/.", "/usr/bin/cat", "/usr/bin/ls"]),
                            ("libc6:arm64.list", ["/usr/lib/aarch64-linux-gnu/libc.so.6"])):
            with open(os.path.join(self.info, name), "w") as f:
                f.write("\n".join(files) + "\n")
        for name, value in (("INFO_DIR", self.info), ("NO_PROCESSES", True)):
            p = mock.patch.object(pkgdb, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(pkgdb, "_q", side_effect=AssertionError("dpkg-query desde el gate"))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(pkgdb, "backend", lambda: "dpkg")
        p.start()
        self.addCleanup(p.stop)
        pkgdb.clear()
        self.addCleanup(pkgdb.clear)

    def test_owners_from_the_lists(self):
        got = pkgdb._search_lists(["/usr/bin/cat", "/usr/lib/aarch64-linux-gnu/libc.so.6", "/tmp/x"])
        self.assertEqual(got, {"/usr/bin/cat": "coreutils", "/usr/lib/aarch64-linux-gnu/libc.so.6": "libc6:arm64"})
        with mock.patch.object(pkgdb, "generation", lambda: None):
            self.assertEqual(pkgdb.owners(["/usr/bin/ls", "/opt/evil"]), {"/usr/bin/ls": "coreutils",
                                                                         "/opt/evil": None})

    def test_an_unreadable_list_is_no_answer_never_no_package(self):
        os.chmod(self.info, 0)
        self.addCleanup(os.chmod, self.info, 0o755)
        if os.access(self.info, os.R_OK):   # root lo lee igual
            self.skipTest("como root, el directorio se lee igual")
        with self.assertRaises(pkgdb.NoAnswer):
            pkgdb._search_lists(["/usr/bin/cat"])


if __name__ == "__main__":
    unittest.main()

"""0.1.3 (A19) · La auditoría entera con un disco de verdad: ext4 y XFS montados y en uso mientras se copian.

El sistema de ficheros está montado y es «el servidor en marcha»; la copia es la de su imagen, hecha sin desmontar. Como
root en Linux. Con ARX_LAB_MARGINS=1, con los márgenes de verdad (varios minutos)."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx import config  # noqa: E402
from arx.modules import coldaudit, coldfs, coldref, coldsource  # noqa: E402
from test_013_coldfs_root import FOO, ROOT, Disks, sh  # noqa: E402

AID = "a1" * 16
REAL = os.environ.get("ARX_LAB_MARGINS") == "1"
MAKE = {"ext4": ("mkfs.ext4", "-q", "-F"), "xfs": ("mkfs.xfs", "-q", "--unsupported", "-f")}


class Snapshot(coldsource.Disk):
    """Lo que da un snapshot: la imagen tal como estaba en ese momento, sin desmontar nada."""

    def take(self):
        copy = self.path + ".snap"
        sh("cp", "--sparse=always", self.path, copy)
        self.path = copy
        super().take()


@unittest.skipUnless(ROOT, "root en Linux")
class Real(unittest.TestCase):
    kind = "ext4"

    def setUp(self):
        if not shutil.which(MAKE[self.kind][0]):
            self.skipTest("falta " + MAKE[self.kind][0])
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.img, self.top, self.base = f"{self.tmp}/disco.img", f"{self.tmp}/mnt", Path(self.tmp) / "w"
        self.base.mkdir(0o700)
        with open(self.img, "wb") as f:
            f.truncate(96 << 20)
        sh(*MAKE[self.kind], self.img)
        os.mkdir(self.top)
        sh("mount", "-o", "loop", self.img, self.top)
        self.addCleanup(subprocess.run, ["umount", "-l", self.top], capture_output=True)
        Disks.fill(self.top, "/dev/vda1 / auto defaults 0 1\n")
        self.put("/usr/bin/bar", FOO)
        self.put("/etc/machine-id", b"c" * 32 + b"\n")
        for i in range(300):
            self.put(f"/usr/bin/p{i:03}", os.urandom(200 + i * 40))
        os.makedirs(self.top + "/var/lib/arx")
        for p in (mock.patch.object(coldref.Live, "mounts", return_value={}), mock.patch.object(coldaudit, "_ask", self.ask),
                  mock.patch.object(coldaudit, "_wait", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        if not REAL:
            p = mock.patch.multiple(coldref, MARGIN_S=1, MARGIN_BLIND_S=1)
            p.start()
            self.addCleanup(p.stop)
        coldref._flush((self.top,))
        time.sleep(125 if REAL else 2.5)
        with coldaudit.edit(self.base, AID) as st:
            st["spoke"] = time.time()
            view = self.view()
            st["refs"] = [{"d": self.keep(view), "at": view["at"]}]
        self.hide, self.between, self.alter, self.seen = (), lambda: None, lambda view: None, self.top

    def put(self, path, data):
        with open(self.top + path, "wb") as f:
            f.write(data)

    def view(self):
        return coldref.collect(coldref.Live(getattr(self, "seen", self.top)))

    def keep(self, view):
        d, blob = coldref.pack(view)
        config.write_file(coldaudit.folder(self.base, AID) / f"{d}.z", blob)
        return d

    def ask(self, _base, _aid, rid, step):
        """El servidor contesta: la marca al disco y su vista, sin lo que esconda."""
        if step == 1:
            with open(self.top + coldref.MARK_PATH, "w", encoding="utf-8") as f:
                json.dump({"id": rid}, f)
                f.flush()
                os.fsync(f.fileno())
            coldref._flush((self.top,))
        view = self.view()
        for p in self.hide:
            view["files"].pop(p)
        self.alter(view)
        with coldaudit.edit(self.base, AID) as st:
            st["run"][f"v{step}"] = self.keep(view)
        if step == 1:
            self.marked()
            self.between()

    def marked(self):
        """La marca ya está en su sitio del disco cuando el servidor contesta: quien lo lee en frío no lee el diario."""
        copy = f"{self.tmp}/mira.img"
        sh("cp", "--sparse=always", self.img, copy)
        out = coldsource.look(copy)
        self.assertNotEqual(out["tag"], coldsource._tag("", out["body"]))

    def audit(self):
        t = time.monotonic()
        res = coldaudit.perform(self.base, AID, Snapshot(self.img), "prueba", wait=60)
        print(f"{self.kind}: {res['verdict']} en {time.monotonic() - t:.1f} s · {res['compared']} comparados · {res['left']} {res['error']}",
              file=sys.stderr)
        return res

    def test_the_same(self):
        res = self.audit()
        self.assertEqual((res["verdict"], res["marked"], res["lies"], res["changes"]), ("clean", True, [], []))
        self.assertGreater(res["compared"], 300)

    def test_what_is_pointed_at_comes_with_its_contents(self):
        """Lo que señala verify-disk y la vista no resume se lee aparte, con el disco ya cerrado por los dos."""
        os.makedirs(self.top + "/srv")
        self.put("/srv/ayuda", b"x" * 500)
        os.chown(self.top + "/srv/ayuda", 70001, 70002)                 # más de 16 bits: van en dos partes del inodo
        os.chmod(self.top + "/srv/ayuda", 0o4755)
        os.makedirs(self.top + "/usr/lib", exist_ok=True)
        self.put("/usr/lib/x.so.1", b"y" * 700)
        os.symlink("x.so.1", self.top + "/usr/lib/x.so")                # se resume aquello a lo que lleva el enlace
        self.put("/etc/ld.so.preload", b"/usr/lib/x.so\n")
        coldref._flush((self.top,))
        copy = f"{self.tmp}/mira.img"
        sh("cp", "--sparse=always", self.img, copy)
        got = coldsource.opened(coldsource.look(copy), "")
        sha, _when, mode, uid, gid = got["now"]["/srv/ayuda"]
        self.assertEqual((sha, mode, uid, gid), (hashlib.sha256(b"x" * 500).hexdigest(), stat.S_IFREG | 0o4755, 70001, 70002))
        self.assertEqual({p: x[0] for p, x in got["loads"].items()}, {"/usr/lib/x.so": hashlib.sha256(b"y" * 700).hexdigest()})

    def test_a_big_one_is_compared_too(self):
        self.put("/usr/bin/grande", os.urandom(9 << 20))
        coldref._flush((self.top,))
        time.sleep(125 if REAL else 2.5)
        with mock.patch.object(coldref, "BIG", 1 << 20):
            res = self.audit()
        self.assertEqual((res["verdict"], res["lies"], [r["path"] for r in res["changes"]], res["left"]),
                         ("review", [], ["/usr/bin/grande"], []))

    def test_what_is_hidden(self):
        self.hide = ("/usr/bin/p007",)
        res = self.audit()
        self.assertEqual((res["verdict"], [(r["what"], r["path"]) for r in res["lies"]]), ("lies", [("hidden", "/usr/bin/p007")]))

    def owned(self):
        os.chown(self.top + "/usr/bin/p007", 70001, 70002)
        ino = coldfs.Folder(self.top).inode("usr/bin/p007")
        self.assertEqual((ino["uid"], ino["gid"]), (70001, 70002))
        coldref._flush((self.top,))
        time.sleep(125 if REAL else 2.5)

    def test_another_owner_is_a_change(self):
        self.owned()
        res = self.audit()
        self.assertEqual((res["verdict"], res["lies"], [(r["what"], r["path"]) for r in res["changes"]]),
                         ("review", [], [("changed", "/usr/bin/p007")]))
        self.assertIn("70001:70002", res["changes"][0]["seal"][1])

    def test_another_owner_the_server_does_not_tell(self):
        self.owned()
        def alter(view):
            view["files"]["/usr/bin/p007"][6:] = [0, 0]
        self.alter = alter
        res = self.audit()
        self.assertEqual((res["verdict"], [(r["what"], r["path"]) for r in res["lies"]]), ("lies", [("content", "/usr/bin/p007")]))

    def test_seen_through_a_mount_with_its_own_map(self):
        self.seen = self.tmp + "/otro"
        os.mkdir(self.seen)
        got = subprocess.run(["mount", "--bind", "-o", "X-mount.idmap=b:0:100000:65536", self.top, self.seen], capture_output=True)
        if got.returncode:
            self.skipTest("mount no sabe de mapas: " + got.stderr.decode("utf-8", "replace")[:200])
        self.addCleanup(subprocess.run, ["umount", "-l", self.seen], capture_output=True)
        self.assertEqual(os.stat(self.seen + "/usr/bin/p007").st_uid, 100000)
        self.assertIn("idmapped", next(opts for at, _kind, opts in coldref.Live._mountinfo() if at == self.seen))
        with mock.patch.object(coldref.Live, "owners", return_value={"map": None, "at": {"/": True}}):
            self.assertEqual(self.audit()["verdict"], "clean")
            self.owned()
            res = self.audit()
        self.assertEqual((res["verdict"], res["lies"], [r["path"] for r in res["changes"]]), ("review", [], ["/usr/bin/p007"]))

    def test_a_busy_server_is_not_accused(self):
        """Mientras se copia, se crean, cambian y borran ficheros, sin mandar nada al disco."""
        def busy():
            for i in range(40):
                self.put(f"/usr/bin/p{i:03}", os.urandom(999))
                self.put(f"/etc/nuevo{i}", b"x")
                os.unlink(f"{self.top}/usr/bin/p{i + 100:03}")
                os.rename(f"{self.top}/usr/bin/p{i + 200:03}", f"{self.top}/usr/bin/q{i:03}")
        self.between = busy
        res = self.audit()
        self.assertEqual((res["verdict"], res["lies"], res["changes"]), ("incomplete", [], []))


class RealXfs(Real):
    kind = "xfs"


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · avisos falsos del campo (podman sin root): el motor de contenedores de su paquete que limpia su propio almacén
de capas no es un borrado en masa (por quién borra y por lo que es; el mismo directorio borrado por otro programa sigue
juzgándose), y un proceso de vida corta tiene nombre en el aviso.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import procring, ransomware, response  # noqa: E402


class ShortLivedNames(unittest.TestCase):
    """Lo que se ejecuta se recuerda por su número (exe, uid, padre, nacimiento), también cuando ya salió."""

    def setUp(self):
        procring.clear()
        self.addCleanup(procring.clear)

    def exec_(self, pid, exe, start, uid=1001, ppid=1, now=None):
        with mock.patch.object(procring, "_stat", lambda p: (ppid, start)), \
                mock.patch.object(procring, "_exe", lambda p: exe if p == pid else "/usr/bin/bash"), \
                mock.patch.object(procring.os, "stat", lambda p: SimpleNamespace(st_uid=uid)):
            procring.observe_exec(pid, now=now)

    def test_a_process_that_already_exited_is_named_by_its_exec(self):
        now = time.time()
        self.exec_(13655, "/usr/bin/podman", 500, now=now - 5)
        procring.observe_exit(13655, now=now - 3)
        got = procring.name_of(13655)
        self.assertEqual((got["exe"], got["uid"], got["start"], got["gone"]), ("/usr/bin/podman", 1001, 500, True))
        self.assertEqual(procring.name_of(13655, at=now - 4)["exe"], "/usr/bin/podman")   # vivo entonces
        self.assertIsNone(procring.name_of(13655, at=now - 10))                          # aún no había nacido
        self.assertIsNone(procring.name_of(4))

    def test_the_number_reused_names_the_one_of_that_moment(self):
        now = time.time()
        self.exec_(77, "/usr/bin/podman", 1, now=now - 30)
        procring.observe_exit(77, now=now - 29)
        self.exec_(77, "/usr/bin/rm", 2, now=now - 5)
        self.assertEqual(procring.name_of(77)["exe"], "/usr/bin/rm")
        self.assertEqual(procring.name_of(77, at=now - 29.5)["exe"], "/usr/bin/podman")

    def test_old_ones_are_forgotten_and_the_ring_is_bounded(self):
        now = time.time()
        self.exec_(9, "/usr/bin/x", 1, now=now - procring.NAMES_TTL_S - 60)
        procring.observe_exit(9, now=now - procring.NAMES_TTL_S - 50)
        self.assertIsNone(procring.name_of(9))
        with mock.patch.object(procring, "NAMES_MAX", 16):
            for p in range(100, 200):
                self.exec_(p, "/usr/bin/y", 1, now=now)
            self.assertLessEqual(len(procring._names), 16)


class RootlessEngineStore(unittest.TestCase):
    """`podman run --rm` de una cuenta sin root borra sus capas en ~/.local/share/containers (de sus subuid): no es un
    borrado de datos de otros. Solo el motor de su paquete y solo dentro de su almacén."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.home = os.path.join(self.root, "home", "ana")
        store = os.path.join(self.home, ".local", "share", "containers")
        self.graph = os.path.join(store, "storage")
        self.dirs = [os.path.join(self.graph, "overlay", "abc", "diff"), os.path.join(self.graph, "overlay", "abc", "work"),
                     os.path.join(self.graph, "overlay-containers", "eca2", "userdata"), os.path.join(store, "cache")]
        for d in self.dirs:
            os.makedirs(d)
        open(os.path.join(self.graph, "storage.lock"), "w").close()
        self.other = os.path.join(self.root, "home", "luis", "docs")
        os.makedirs(self.other)
        self.uid = os.getuid() if os.getuid() != 0 else 1001
        self.w = ransomware.Watch([os.path.join(self.root, "home")], enforce=lambda: False)
        self.keys = []
        for i, d in enumerate(self.dirs + [self.other]):
            k = b"k%d" % i
            self.w._dir_paths[k] = d
            self.keys.append(k)
        procring.clear()
        self.addCleanup(procring.clear)
        self.signed = {"/usr/bin/podman": "podman", "/usr/bin/buildah": "buildah", "/usr/bin/rm": "coreutils"}

    def judge(self, keys, info, owners_others=True):
        ransomware._pending.clear()
        from arx.modules import provenance, secretreads
        real_lstat = os.lstat

        def lstat(p):   # los ficheros de las capas son de sus subuid (otro uid que el de la cuenta)
            st = real_lstat(p)
            if owners_others and p.startswith(self.graph + "/"):
                return SimpleNamespace(**{k: getattr(st, k) for k in ("st_mode", "st_ino", "st_dev")}, st_uid=100000)
            return st
        with mock.patch.object(response, "_is_own_process", return_value=False), \
                mock.patch.object(ransomware, "_session_class", return_value="nonadmin"), \
                mock.patch.object(provenance, "package_of", side_effect=lambda p: self.signed.get(p)), \
                mock.patch.object(secretreads, "_signed", side_effect=lambda p: self.signed.get(p)), \
                mock.patch.object(ransomware, "canary_touched", return_value=False), \
                mock.patch.object(ransomware.os, "lstat", lstat), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home)):
            return self.w.judge_deletes(5, set(keys), proc=lambda p_: dict(info), via="p:5")

    def info(self, exe):
        return {"pid": 5, "exe": exe, "uid": self.uid, "uids": [self.uid], "start": 1, "ppid": 1}

    def test_podman_of_its_package_cleaning_its_own_store_is_not_a_wiper(self):
        self.assertIsNone(self.judge(self.keys[:4], self.info("/usr/bin/podman")))
        self.assertIsNone(self.judge(self.keys[:4], self.info("/usr/bin/buildah")))

    def test_the_same_store_deleted_by_another_program_is_still_judged(self):
        f = self.judge(self.keys[:4], self.info("/usr/bin/rm"))
        self.assertEqual((f["kind"], f["sev"]), ("data_destruction", "crit"))

    def test_podman_deleting_outside_its_store_or_not_of_its_package_is_judged(self):
        f = self.judge(self.keys, self.info("/usr/bin/podman"))              # y la carpeta de otra cuenta
        self.assertIsNotNone(f)
        self.signed.pop("/usr/bin/podman")                                   # no es el de su paquete (o cambió)
        self.assertIsNotNone(self.judge(self.keys[:4], self.info("/usr/bin/podman")))

    def test_a_store_without_the_shape_of_one_or_of_another_account_is_not_its_store(self):
        os.unlink(os.path.join(self.graph, "storage.lock"))
        self.assertIsNotNone(self.judge(self.keys[:4], self.info("/usr/bin/podman")))
        open(os.path.join(self.graph, "storage.lock"), "w").close()
        self.assertIsNotNone(self.judge(self.keys[:4], {**self.info("/usr/bin/podman"), "uid": self.uid + 7}))
        self.assertIsNotNone(self.judge(self.keys[:4], {**self.info("/usr/bin/podman"), "uid": 0, "uids": [0]}))

    def test_root_is_not_the_rootless_engine(self):
        """Aunque su almacén tenga la forma y sea suyo: el motor de root guarda en /var/lib/containers, y root no se
        exime por esto."""
        real = os.lstat
        with mock.patch.object(ransomware.os, "lstat", lambda p: SimpleNamespace(
                **{k: getattr(real(p), k) for k in ("st_mode", "st_ino", "st_dev")}, st_uid=0)), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home)):
            self.assertTrue(ransomware._engine_stores(0))                      # su forma y su dueño, sí
            from arx.modules import secretreads
            with mock.patch.object(secretreads, "_signed", lambda p: "podman"):
                self.assertFalse(ransomware.engine_store_cleanup({"exe": "/usr/bin/podman", "uid": 0}, self.dirs))

    def test_its_storage_conf_graphroot_counts(self):
        alt = os.path.join(self.root, "srv-ana", "storage")
        moved = [os.path.join(alt, "overlay", "x", "diff"), os.path.join(alt, "overlay", "y", "diff")]
        for d in moved:
            os.makedirs(d)
        open(os.path.join(alt, "storage.lock"), "w").close()
        os.makedirs(os.path.join(self.home, ".config", "containers"))
        with open(os.path.join(self.home, ".config", "containers", "storage.conf"), "w") as f:
            f.write(f'[storage]\ndriver = "overlay"\ngraphroot = "{alt}"\n')
        with mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home)):
            self.assertIn(alt, ransomware._engine_stores(self.uid))
        from arx.modules import secretreads
        with mock.patch.object(secretreads, "_signed", lambda p: "podman"), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home)):
            self.assertTrue(ransomware.engine_store_cleanup(self.info("/usr/bin/podman"), moved))
            self.assertFalse(ransomware.engine_store_cleanup(self.info("/usr/bin/podman"), moved + [self.other]))

    def test_a_short_lived_deleter_is_named_in_the_alert(self):
        """El proceso ya salió (sin exe en /proc): su nombre, el de su exec."""
        with mock.patch.object(procring, "name_of", lambda pid, at=None: {"exe": "/usr/bin/rm", "uid": self.uid,
                                                                         "ppid": 1, "start": 1, "gone": True}):
            f = self.judge(self.keys[:4], {"pid": 5, "cgroup": ""})
        self.assertTrue(f["detail"].startswith("/usr/bin/rm (pid 5)"), f["detail"])
        with mock.patch.object(procring, "name_of", lambda pid, at=None: {"exe": "/usr/bin/podman", "uid": self.uid,
                                                                         "ppid": 1, "start": 1, "gone": True}):
            self.assertIsNone(self.judge(self.keys[:4], {"pid": 5, "cgroup": ""}))   # y salido, también se reconoce


if __name__ == "__main__":
    unittest.main()

"""Lo que corre un proceso y lo que hay en su ruta (0.1.2, exeid): el mismo fichero, una copia igual, el de antes de actualizar
su paquete, el de la imagen de su contenedor, u otro. Y las piezas con las que se sabe: una ruta como la resuelve otro proceso
(safepath.stat_as) y si un paquete cambió desde un instante (pkgtx.changed_since)."""
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import (  # noqa: E402
    containers, exeid, fsworker, fusefence, kshield, pkgdb, pkgtx, procid, provenance, rpmtrust, safepath, statsig,
)

T0 = 1_700_000_000.0


class _Files(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def file(self, name, text="x" * 100):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.utime(path, (T0, T0))
        return path


class _Procs(_Files):
    """`self.runs[pid] = (lo que dice el enlace, el fichero que corre)`: el /proc de unos cuantos procesos."""

    def setUp(self):
        super().setUp()
        self.runs, self.hashed, self.pkg = {}, [], "paquete"
        self.changed, self.open, self.replaced, self.started = True, False, True, T0
        self.path = self.file("usr/bin/prog")
        stat, link, hashes = exeid._stat, exeid._link, fsworker.file_hash
        at = lambda p: self.runs.get(int(p.split("/")[2])) if p.startswith("/proc/") and p.endswith("/exe") else None  # noqa: E731

        def file_hash(path, *a, **k):
            self.hashed.append(path)
            return hashes(at(path)[1] if at(path) else path, *a, **k)

        def package_of(path):
            if self.pkg is provenance.NoAnswer:
                raise provenance.NoAnswer("dpkg")
            return self.pkg

        def run(pid):
            return stat(self.runs[pid][1]) if self.runs.get(pid) and self.runs[pid][1] else None
        for p in (mock.patch.object(exeid, "_link", lambda p: (at(p) or (None,))[0] if "/exe" in p else link(p)),
                  mock.patch.object(exeid, "_sums", type(exeid._sums)()),
                  mock.patch.object(statsig, "settled", lambda st, now_ns=None: st.st_mtime == T0),
                  mock.patch.object(fusefence, "stat_proc_exe", run),
                  mock.patch.object(fusefence, "safe_stat", lambda p, follow=True: stat(p)),
                  mock.patch.object(fsworker, "file_hash", file_hash),
                  mock.patch.object(procid, "started_at", lambda pid: self.started),
                  mock.patch.object(procid, "_replaced_ok", lambda *a, **k: self.replaced),
                  mock.patch.object(provenance, "package_of", package_of),
                  mock.patch.object(pkgtx, "changed_since", lambda pkg, at: self.changed if at == T0 else None),
                  mock.patch.object(pkgtx, "open_now", lambda: self.open),
                  mock.patch.object(containers, "of_process", lambda pid: self.box),
                  mock.patch.object(kshield, "_root_overlay_upper", lambda pid, proc="/proc": self.upper)):
            p.start()
            self.addCleanup(p.stop)
        self.box = self.upper = None

    def run_(self, real, link=None, pid=7):
        self.runs[pid] = (link or self.path, real)
        return exeid.of(pid)


class WhatAProcessRuns(_Procs):
    def test_the_file_of_that_path(self):
        self.assertEqual(self.run_(self.path), exeid.SAME)
        self.assertEqual(self.hashed, [])
        self.assertEqual(exeid.of(7, self.path), exeid.SAME)
        self.assertFalse(exeid.another(7, self.path))

    def test_nothing_to_say(self):
        self.assertIsNone(exeid.of(99))                            # ya no está
        self.run_(self.path)
        self.assertIsNone(exeid.of(7, "/usr/bin/otro"))            # hizo otro exec
        self.assertEqual(exeid.of(7, self.path + " (deleted)"), exeid.SAME)
        for pid in (None, True, 0, -1, "7", 99):
            self.assertFalse(exeid.another(pid, self.path), pid)

    def test_one_that_changes_while_it_is_looked_at(self):
        other = self.file("otro", "y" * 100)
        self.runs[7] = (self.path, other)

        def then(pid):
            self.runs[7] = ("/usr/bin/otro", other)
            return os.stat(other)
        with mock.patch.object(fusefence, "stat_proc_exe", then):
            self.assertIsNone(exeid.of(7))

    def test_the_same_content(self):
        """Otro inodo con lo mismo dentro: la vista de un overlay, la copia de un contenedor de sistema."""
        self.assertEqual(self.run_(self.file("copia/prog")), exeid.COPY)
        self.assertEqual(self.hashed, ["/proc/7/exe", self.path])
        self.assertEqual(exeid.of(7), exeid.COPY)
        self.assertEqual(len(self.hashed), 2)                      # no se vuelve a leer mientras no cambien
        self.assertEqual(self.run_(self.file("copia/prog"), self.path + " (deleted)"), exeid.COPY)      # reinstalado
        os.utime(self.path)                                        # recién cambiado: no se guarda
        self.hashed.clear()
        self.assertEqual((exeid.of(7), exeid.of(7)), (exeid.COPY, exeid.COPY))
        self.assertEqual(self.hashed.count(self.path), 2)

    def test_so_many_are_remembered(self):
        with mock.patch.object(exeid, "KEEP", 2):
            for n in range(4):
                self.run_(self.file(f"c{n}/prog"))
        self.assertEqual(len(exeid._sums), 2)

    def test_one_that_was_just_written_is_read_again(self):
        copy = self.file("copia/prog")
        os.utime(copy, (T0 + 1, T0 + 1))
        for times in (1, 2):
            self.hashed.clear()
            self.assertEqual(self.run_(copy), exeid.COPY)
            self.assertIn("/proc/7/exe", self.hashed, times)
        self.assertNotIn(statsig.sig(os.stat(copy)), exeid._sums)
        self.assertLessEqual(len(exeid._sums), 1, "solo el de la ruta, que ya no cambia")

    def test_another_content(self):
        for name, text in (("a", "y" * 100), ("b", "x" * 99)):
            self.hashed.clear()
            self.assertEqual(self.run_(self.file(name, text)), exeid.OTHER, name)
            self.assertEqual(len(self.hashed), 2 if name == "a" else 0, name)       # con otro tamaño no hace falta leerlo
            self.assertTrue(exeid.another(7, self.path))
        os.makedirs(os.path.join(self.root, "d"))                  # y lo que no es un fichero, tampoco
        self.assertFalse(exeid._alike("x", os.stat(self.path), "y", os.stat(os.path.join(self.root, "d"))))

    def test_one_that_changed_while_it_was_read(self):
        self.runs[7] = (self.path, self.file("copia/prog"))
        with mock.patch.object(fsworker, "file_hash", lambda p, *a, **k: {"hex": "a", "st": {"dev": 1, "ino": 2}}):
            self.assertEqual(exeid.of(7), exeid.OTHER)
        with mock.patch.object(fsworker, "file_hash", return_value=None):
            self.assertEqual(exeid.of(7), exeid.OTHER)

    def test_nothing_there_or_a_mount_that_is_not_read(self):
        self.assertEqual(self.run_(self.path, "/usr/bin/no-esta"), exeid.OTHER)
        self.assertEqual(self.run_(None), exeid.OTHER)

    def test_the_one_before_an_update(self):
        old, link = self.file("viejo", "v" * 100), self.path + " (deleted)"
        self.assertEqual(self.run_(old, link), exeid.UPDATED)
        self.assertFalse(exeid.another(7, self.path))
        for name, value, want in (("changed", False, exeid.OTHER), ("replaced", False, exeid.OTHER),
                                  ("started", None, exeid.OTHER), ("pkg", None, exeid.OTHER),
                                  ("pkg", provenance.NoAnswer, None)):
            with mock.patch.object(self, name, value):
                self.assertEqual(exeid.of(7), want, name)
        self.open, self.changed = True, False                      # a medias: aún no se sabe
        self.assertIsNone(exeid.of(7))
        self.changed = True
        self.assertEqual(exeid.of(7), exeid.UPDATED)
        os.unlink(self.path)                                       # actualizado a uno que ya no lo trae
        self.assertEqual(exeid.of(7), exeid.UPDATED)

    def ask(self, old, ask=True):
        return exeid.replaced(old, self.path, self.started, ask=ask)

    def test_a_file_replaced_while_it_was_open(self):
        for cache in (exeid._replaced, exeid._unasked):
            cache.clear()
            self.addCleanup(cache.clear)
        self.kind, now = "dpkg", [5000.0]
        for p in (mock.patch.object(exeid.time, "monotonic", lambda: now[0]), mock.patch.object(pkgdb, "backend", lambda: self.kind)):
            p.start()
            self.addCleanup(p.stop)
        old = self.file("viejo.so", "v" * 90)
        self.pkg = provenance.NoAnswer
        self.assertIsNone(self.ask(old))                           # sin respuesta no se guarda nada
        self.pkg, self.changed = "paquete", False
        self.assertEqual(self.ask(old), exeid.OTHER)
        self.changed = True                                        # el gestor lo apunta más tarde
        self.assertEqual(self.ask(old), exeid.OTHER)
        now[0] += exeid.AGAIN_S
        self.assertEqual(self.ask(old, ask=False), exeid.OTHER)    # lo de antes, y queda para preguntarlo
        self.assertTrue(exeid.ask_pending())
        self.assertFalse(exeid.ask_pending())
        self.changed, now[0] = False, now[0] + 9 * exeid.AGAIN_S
        self.assertEqual(self.ask(old, ask=False), exeid.UPDATED)  # fue su paquete: ya no cambia
        self.pkg = None
        self.assertEqual(self.ask(self.file("otro.so", "o" * 90)), exeid.FOREIGN)
        self.pkg = "paquete"
        self.assertEqual(self.ask(self.file("igual.so")), exeid.COPY)      # la misma versión, instalada otra vez
        self.assertEqual(self.ask(self.file("mismo-tamaño.so", "z" * 100)), exeid.OTHER)
        self.assertIsNone(self.ask(self.path + ".no"))
        self.kind = "none"
        self.assertIsNone(self.ask(self.file("sin-base.so", "s" * 90)))

    def test_a_file_that_is_no_longer_there(self):
        for cache in (exeid._replaced, exeid._unasked):
            cache.clear()
            self.addCleanup(cache.clear)
        old, taken = self.file("quitado", "q" * 90), [False]
        os.unlink(self.path)
        with mock.patch.object(pkgdb, "backend", lambda: "dpkg"), mock.patch.object(fusefence, "last_why", lambda: self.why), \
                mock.patch.object(pkgtx, "removed_since", lambda name, at: taken[0] and name == os.path.basename(self.path)):
            self.why, taken[0] = "risky", True                     # no se pudo mirar: no es que falte
            self.assertIsNone(self.ask(old))
            self.why, taken[0], self.open = "missing", False, True
            self.assertIsNone(self.ask(old))                       # con una transacción a medias no se sabe
            self.open = False
            self.assertIsNone(self.ask(old, ask=False))
            taken[0] = True
            self.assertTrue(exeid.ask_pending())
            self.assertEqual(self.ask(old, ask=False), exeid.REMOVED)
            exeid._replaced.clear()
            taken[0] = False
            self.assertEqual(self.ask(old), exeid.OTHER)

    def test_born_while_rpm_was_writing_its_package(self):
        """rpm fecha la instalación antes de escribir los ficheros."""
        written = os.stat(self.path).st_ctime
        with mock.patch.object(pkgdb, "backend", lambda: self.kind), mock.patch.object(pkgdb, "installed_at", lambda p: self.at):
            for self.kind, self.at, born, want in (("rpm", written - 9, written - 5, True), ("rpm", written - 9, written + 5, False),
                                                   ("rpm", written - 9999, written - 5, False), ("dpkg", written - 9, written - 5, False),
                                                   ("rpm", None, written - 5, False)):
                self.assertIs(exeid._written_then("p", self.path, born), want, (self.kind, self.at, born))

    def test_whether_the_package_changed(self):
        self.assertTrue(exeid.changed_since("p", T0))
        for at, want in ((T0 + 9, True), (T0 + 5, False), (None, False)):                        # el registro ya no lo dice
            with mock.patch.object(pkgdb, "installed_at", return_value=at):
                self.assertEqual(exeid.changed_since("p", T0 + 5), want, at)
        with mock.patch.object(pkgdb, "installed_at", side_effect=AssertionError):
            self.changed = False
            self.assertFalse(exeid.changed_since("p", T0))

    def test_what_is_known_of_the_path_is_of_that_file(self):
        self.runs[7] = (self.path, self.path)
        with mock.patch.object(provenance, "verify_file", lambda p, deep=False: {"verified": True, "p": p, "deep": deep}):
            self.assertEqual(exeid.package(7, self.path + " (deleted)"), "paquete")
            self.assertEqual(exeid.verify(7, self.path + " (deleted)", deep=True), {"verified": True, "p": self.path,
                                                                                    "deep": True})
            self.runs[7] = (self.path, self.file("otro", "y"))
            self.assertIsNone(exeid.package(7, self.path))
            got = exeid.verify(7, self.path)
        self.assertFalse(got["verified"])
        self.assertIn(self.path, got["reason"])
        self.assertIn("no es el fichero", got["reason"])

    def test_what_was_verified_is_the_file_that_was_there(self):
        """Lo dicho de una ruta vale mientras el fichero sea ese."""
        from arx.modules import sensors
        from arx import memo
        self.runs[7], asked = (self.path, self.path), []
        ok, t = [True], [10.0]
        cache = memo.Memo(ttl=3600.0, retry=5.0, retry_max=300.0, clock=lambda: t[0])
        with mock.patch.object(provenance, "verify_file", lambda p, deep=False: asked.append(p) or {"verified": ok[0]}), \
                mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(sensors, "_verified_cache", cache):
            self.assertTrue(sensors._verified_exe(self.path, None, 7))
            t[0] = 20.0
            self.assertTrue(sensors._verified_exe(self.path, None, 7))
            self.assertEqual(len(asked), 1)
            ok[0] = False
            self.file("usr/bin/prog", "z" * 101)     # otro tamaño: aquí todo cuenta como asentado, y dos escrituras caben en un tic
            t[0] = 30.0
            self.assertIs(sensors._verified_exe(self.path, None, 7), False)
            t[0] = 40.0
            self.assertIs(sensors._verified_exe(self.path, None, 7), False)
            self.assertEqual(len(asked), 2)
            ok[0] = True
            t[0] = 40.0 + 3600
            self.assertTrue(sensors._verified_exe(self.path, None, 7), "y cada hora, otra vez")
            self.runs[7] = (self.path, self.file("otro", "y"))
            self.assertIs(sensors._verified_exe(self.path, None, 7), False, "corre otro fichero")


class TheOneOfAnImage(_Procs):
    """El de la imagen de un contenedor del sistema: en el overlay de su raíz, y no en la capa donde se escribe."""

    def setUp(self):
        super().setUp()
        self.upper = os.path.join(self.root, "upper")
        os.mkdir(self.upper)
        self.box = {"id": "abc"}
        self.users = {"/proc/7/ns/user": "user:[1]", "/proc/1/ns/user": "user:[1]"}
        self.mount = {"point": "/", "fstype": "overlay"}
        self.runs[7] = ("/usr/bin/suyo", self.path)
        link, real = exeid._link, os.open
        for p in (mock.patch.object(exeid, "_link", lambda p: self.users.get(p) if p.endswith("/ns/user") else link(p)),
                  mock.patch.object(exeid.os, "open", lambda p, *a, **k: real(self.path if p == "/proc/7/exe" else p,
                                                                              os.O_RDONLY)),
                  mock.patch.object(fusefence, "mount_of_fd", lambda fd, pid=None: self.mount)):
            p.start()
            self.addCleanup(p.stop)

    def test_as_the_image_brings_it(self):
        self.assertEqual(exeid.of(7), exeid.IMAGE)
        self.assertFalse(exeid.another(7, "/usr/bin/suyo"))

    def test_written_later_or_not_of_the_image(self):
        for name, value in (("box", None), ("box", {"id": "abc", "rootless": True}), ("upper", None),
                            ("upper", "/no/esta"), ("mount", None), ("mount", {"point": "/usr/bin", "fstype": "overlay"}),
                            ("mount", {"point": "/", "fstype": "ext4"}),
                            ("users", {"/proc/7/ns/user": "user:[2]", "/proc/1/ns/user": "user:[1]"}),
                            ("users", {})):
            with mock.patch.object(self, name, value):
                self.assertEqual(exeid.of(7), exeid.OTHER, (name, value))
        with mock.patch.object(exeid.os, "open", side_effect=OSError):
            self.assertEqual(exeid.of(7), exeid.OTHER)
        self.file("upper/usr/bin/suyo")                            # lo cambió el contenedor
        self.assertEqual(exeid.of(7), exeid.OTHER)


class AsItResolvesIt(_Files):
    """Una ruta tal como la ve un proceso con otra raíz."""

    def setUp(self):
        super().setUp()
        self.c = os.path.join(self.root, "c")
        self.file("c/usr/bin/runc", "suyo")
        self.file("usr/bin/runc", "de fuera")

    def link(self, name, target):
        os.symlink(target, os.path.join(self.c, name))

    def ino(self, name, start=None):
        got = safepath.stat_as(self.c, name, start)
        return got and (got[0].st_ino == os.stat(os.path.join(self.c, "usr/bin/runc")).st_ino, got[1])

    def test_a_plain_one(self):
        self.assertEqual(self.ino("/usr/bin/runc"), (True, "/usr/bin/runc"))
        self.assertEqual(self.ino("//usr/./bin//runc"), (True, "/usr/bin/runc"))
        for name in ("/usr/bin/nada", "/usr/bin/runc/", "/usr/bin/runc/x", "/usr/bin/runc\0"):
            self.assertIsNone(self.ino(name), name)
        self.assertEqual(safepath.stat_as(self.c, "/usr/bin/")[1], "/usr/bin")
        self.assertEqual(safepath.stat_as(self.c, "/")[1], "/")
        self.assertIsNone(safepath.stat_as(self.c + "/no", "/usr"))

    def test_its_links_start_in_its_root(self):
        self.link("abs", "/usr/bin/runc")
        self.link("bin", "/usr/bin")
        self.link("rel", "usr/bin")
        self.link("sube", "../../../usr/bin/runc")
        self.link("usr/fuera", os.path.join(self.root, "usr/bin/runc"))
        for name in ("/abs", "/bin/runc", "/rel/runc", "/sube", "/usr/../../../usr/bin/runc", "/usr/bin/../bin/runc"):
            self.assertEqual(self.ino(name), (True, "/usr/bin/runc"), name)
        self.assertIsNone(self.ino("/usr/fuera"))                  # esa ruta, en su raíz, no existe
        self.link("a", "b")
        self.link("b", "a")
        self.assertIsNone(self.ino("/a"))

    def test_from_where_another_process_is(self):
        """Desde su raíz o desde su carpeta, tal como lo resuelve él."""
        box = os.path.join(self.root, "box")
        mine = self.file("box/srv/dato")
        self.file("srv/dato")
        os.makedirs(os.path.join(self.root, "proc/7"))
        os.symlink(box, os.path.join(self.root, "proc/7/root"))
        os.symlink(os.path.join(box, "srv"), os.path.join(self.root, "proc/7/cwd"))
        os.symlink("/srv/dato", os.path.join(box, "enlace"))
        st = os.stat(mine)
        for name in ("/enlace", "/srv/dato", "dato", "../enlace"):
            got = safepath.stat_as(os.path.join(self.root, "proc/7/root"), name, os.path.join(self.root, "proc/7/cwd"))
            self.assertEqual((got[0].st_dev, got[0].st_ino), (st.st_dev, st.st_ino), name)

    def test_from_a_folder_of_its_own(self):
        self.assertEqual(self.ino("bin/runc", os.path.join(self.c, "usr")), (True, None))
        self.assertEqual(self.ino("/usr/bin/runc", os.path.join(self.c, "usr")), (True, "/usr/bin/runc"))
        self.assertEqual(self.ino("usr/bin/runc"), (True, "/usr/bin/runc"))                       # sin carpeta, desde su raíz
        self.link("usr/abs", "/usr/bin/runc")
        self.assertEqual(self.ino("abs", os.path.join(self.c, "usr")), (True, "/usr/bin/runc"))
        self.assertIsNone(self.ino("bin/runc", os.path.join(self.c, "no")))

    def test_a_mount_that_is_not_read(self):
        there = [lambda fd, pid=None: True]
        if hasattr(os, "O_PATH"):                                  # también si se llega a él a mitad de camino
            there.append(lambda fd, pid=None: os.fstat(fd).st_ino == os.stat(self.c + "/usr").st_ino)
        for risky in there:                                        # cada carpeta, en un montaje suyo
            with mock.patch.object(fusefence, "fd_risky", risky), \
                    mock.patch.object(fusefence, "mnt_id", lambda fd, proc=None: os.fstat(fd).st_ino):
                self.assertIsNone(self.ino("/usr/bin/runc"))
                self.assertIs(safepath.gone_as(self.c, "/usr/bin/runc"), False)       # de eso no se sabe
                self.assertIs(safepath.gone_as(self.c, "/usr/no"), False)
        with mock.patch.object(fusefence, "fd_risky", lambda fd, pid=None: os.fstat(fd).st_ino == os.stat(self.c + "/usr").st_ino):
            self.assertIsNone(self.ino("bin/runc", self.c + "/usr"))                       # ni donde empieza
        self.assertIs(safepath.gone_as(self.c, "/usr/no"), True)
        self.assertIs(safepath.gone_as(self.c, "/usr/bin/runc"), False)
        self.assertIs(safepath.gone_as(self.c + "/no", "/usr"), True)

    def test_no_descriptor_is_left_open(self):
        self.link("abs", "/usr/bin/runc")
        folder = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
        before = len(os.listdir(folder))
        for name in ("/abs", "/usr/bin/nada", "/", "/usr/bin/runc", "/usr/.."):
            safepath.stat_as(self.c, name)
            safepath.stat_as(self.c, name, self.c + "/usr")
        self.assertEqual(len(os.listdir(folder)), before)


class WhetherAPackageChanged(unittest.TestCase):
    LOG = """2023-11-14 10:00:00 install borg:amd64 <none> 1.0
2023-11-14 10:00:01 status unpacked borg:amd64 1.0
2023-11-14 10:00:02 status installed borg:amd64 1.0
2023-11-14 11:00:00 upgrade borg:amd64 1.0 1.1
2023-11-14 11:00:01 status half-installed borg:amd64 1.0
2023-11-14 11:00:05 status unpacked borg:amd64 1.1
2023-11-14 11:00:06 status installed borg:amd64 1.1
2023-11-14 12:00:00 install borg:amd64 1.1 1.1
2023-11-14 12:00:05 status unpacked borg:amd64 1.1
2023-11-14 12:30:00 trigproc man-db:amd64 2.0 <none>
2023-11-14 12:30:05 status installed man-db:amd64 2.0
""".split("\n")

    def since(self, name, hour, windows=None):
        import time
        at = time.mktime(time.strptime(f"2023-11-14 {hour}", "%Y-%m-%d %H:%M:%S"))
        with mock.patch.object(pkgtx, "windows", lambda: windows or pkgtx._parse(self.LOG)):
            return pkgtx.changed_since(name, at)

    def test_by_the_log(self):
        self.assertIs(self.since("borg", "10:30:00"), True)        # 1.0 → 1.1
        self.assertIs(self.since("borg:amd64", "11:00:03"), True)  # terminó después
        self.assertIs(self.since("borg", "11:30:00"), False)       # la misma versión otra vez: los mismos ficheros
        self.assertIsNone(self.since("borg", "12:30:00"))
        self.assertIsNone(self.since("nada", "10:30:00"))
        self.assertIsNone(self.since("man-db", "10:30:00"))        # un disparador no trae ficheros

    def test_with_the_one_of_dnf(self):
        ws = [{"t0": 100.0, "t1": 101.0, "ver": "1-1", "kind": "installed"}, {"t0": 200.0, "t1": 201.0, "ver": "1-2",
                                                                            "kind": "upgrade"},
              {"t0": 300.0, "t1": None, "ver": "1-2", "kind": "reinstall"}]
        with mock.patch.object(pkgtx, "windows", lambda: {"x": ws}):
            self.assertEqual([pkgtx.changed_since("x", t) for t in (50.0, 150.0, 250.0, 350.0)], [True, True, False, None])

    def test_when_the_package_of_a_program_was_removed(self):
        log = pkgtx._parse("""2023-11-14 10:00:00 install python3.12-minimal:amd64 <none> 3.12.3
2023-11-14 10:00:01 status unpacked python3.12-minimal:amd64 3.12.3
2023-11-14 11:00:00 upgrade python3-minimal:amd64 3.12.3 3.14.1
2023-11-14 11:00:01 status unpacked python3-minimal:amd64 3.14.1
2023-11-14 11:30:00 remove python3.12-venv:amd64 3.12.3 <none>
2023-11-14 11:30:01 status not-installed python3.12-venv:amd64 <none>
2023-11-14 12:00:00 remove python3.12-minimal:amd64 3.12.3 <none>
2023-11-14 12:00:03 status not-installed python3.12-minimal:amd64 <none>
""".split("\n"))
        t = {name: [w["t1"] for w in ws][-1] for name, ws in log.items()}["python3.12-minimal"]
        with mock.patch.object(pkgtx, "windows", lambda: self.found), mock.patch.object(pkgdb, "backend", lambda: self.kind):
            self.found, self.kind = log, "dpkg"
            self.assertEqual([pkgtx.removed_since("python3.12", at) for at in (t - 7200, t - 1, t)], [True, True, False])
            self.assertFalse(pkgtx.removed_since("python3.14", t - 7200))
            self.found = {"python3": [{"t0": 90.0, "t1": 95.0, "ver": "3.14.1-1", "kind": "upgrade"}]}
            self.assertFalse(pkgtx.removed_since("python3.13", 50.0))      # en dpkg, cada versión es un paquete
            self.kind = "rpm"
            self.assertEqual([pkgtx.removed_since("python3.13", at) for at in (50.0, 95.0)], [True, False])
            self.found["python3"][0]["kind"] = "reinstall"
            self.assertFalse(pkgtx.removed_since("python3.13", 50.0))

    def test_when_it_was_installed(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(pkgdb, "INFO_DIR", d), \
                mock.patch.object(pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgdb, "lookup", lambda p: SimpleNamespace(arch="amd64") if p != "raro" else None):
            for name, at in (("libc6:amd64.list", 5), ("borg.list", 7), ("raro.list", 9)):
                with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n"):
                    pass
                os.utime(os.path.join(d, name), (at, at))
            self.assertEqual([pkgdb.installed_at(p) for p in ("libc6:amd64", "libc6", "borg", "raro", "nada")],
                             [5, 5, 7, 9, None])
        from datetime import datetime, timezone
        with mock.patch.object(pkgdb, "backend", lambda: "rpm"), \
             mock.patch.object(rpmtrust, "installed_at", lambda p: datetime.fromtimestamp(9, timezone.utc) if p == "a" else None):
            self.assertEqual((pkgdb.installed_at("a"), pkgdb.installed_at("b")), (9.0, None))


if __name__ == "__main__":
    unittest.main()

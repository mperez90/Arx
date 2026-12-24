"""0.1.2 · apagado: qué montaje se ve en un directorio de Arx, y lo que se escribe por descriptor.

  · «encima» lo decide el montaje por el que se llega al directorio, no su sistema de ficheros: otro directorio del
    mismo disco montado encima (un bind) es «encima» como otro sistema de ficheros; «sustituido» es el mismo montaje
    con otro directorio (otro inodo);
  · un juicio de hace menos de un segundo solo sirve para negar otra vez: un «fuera» nuevo se juzga siempre;
  · lo que se escribe relativo a un descriptor (safepath, la cuarentena, las copias de recuperación, la exportación)
    va al montaje del directorio de ahora, también tras quitar lo de encima;
  · un montaje esperado se reconoce por lo que /etc/fstab dice de él (origen y tipo), no por su punto de montaje;
  · Arx parado con el sistema parándose: si el arranque sigue siendo el mismo y el sistema ya no se para, se dice en
    crítico (al volver el guardián, o a los 10 min), y el testigo lo dice si el servidor sigue contestando;
  · la configuración y lo que se compara al arrancar, leídos una vez juzgados los directorios."""
import errno
import json
import os
import shutil
import sys
import tempfile
import struct
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_0112_apagado_final as t  # noqa: E402
import test_0112_apagado_tardio as tt  # noqa: E402

from arx import config, sdbus  # noqa: E402
from arx.modules import guard, selfprotect, service  # noqa: E402


def _mount(mid, point, root="/", parent=1, dev=None, fstype="ext4", source="/dev/vda1"):
    return {"id": mid, "parent": parent, "dev": dev if dev is not None else os.makedev(254, 1), "root": root,
            "point": point, "fstype": fstype, "source": source}


class WhichDirectoryOfItsFilesystem(unittest.TestCase):
    """place_src: qué directorio de su sistema de ficheros se ve en una ruta (la raíz del montaje por el que se llega,
    más lo que queda de la ruta): el mismo en cualquier espacio de montajes."""

    def src(self, mount, real):
        with mock.patch.object(config, "mount_at", lambda path, host=False, info=None: (mount, real)):
            return config.place_src("/var/lib/arx")

    def test_through_the_root_mount_it_is_the_path(self):
        self.assertEqual(self.src(_mount(22, "/"), "/var/lib/arx"), "/var/lib/arx")

    def test_through_the_bind_that_systemd_gives_the_unit_it_is_the_same(self):
        self.assertEqual(self.src(_mount(90, "/var/lib/arx", "/var/lib/arx"), "/var/lib/arx"), "/var/lib/arx")

    def test_another_directory_mounted_over_it_is_another(self):
        self.assertEqual(self.src(_mount(91, "/var/lib/arx", "/var/lib/arx.falso"), "/var/lib/arx"),
                         "/var/lib/arx.falso")

    def test_another_directory_mounted_over_a_parent_is_another(self):
        self.assertEqual(self.src(_mount(92, "/var/lib", "/srv/otro"), "/var/lib/arx"), "/srv/otro/arx")

    def test_a_deleted_root_is_still_the_directory_it_was(self):
        self.assertEqual(self.src(_mount(90, "/var/lib/arx", "/var/lib/arx//deleted"), "/var/lib/arx"),
                         "/var/lib/arx")

    def test_without_knowing_the_mount_nothing_is_said(self):
        self.assertIsNone(self.src(None, None))
        self.assertIsNone(self.src(_mount(93, "/otra"), "/var/lib/arx"))

    @unittest.skipUnless(os.path.isdir("/proc/self/fdinfo") and hasattr(os, "O_PATH"), "Linux")
    def test_on_linux_the_mount_is_the_one_of_the_descriptor(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        m, real = config.mount_at(d)
        self.assertIsNotNone(m)
        self.assertEqual(real, d)
        self.assertTrue(d == m["point"] or d.startswith(m["point"].rstrip("/") + "/"))
        self.assertTrue(config.place_src(d).endswith(os.path.basename(d)))
        self.assertEqual(config._fs_id(d)["src"], config.place_src(d))

    def test_the_mountinfo_lines(self):
        text = ("22 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n"
                "90 22 254:1 /var/lib/arx\\040falso /var/lib/arx rw master:1 - ext4 /dev/vda1 rw\n"
                "basura\n")
        got = config.parse_mountinfo(text)
        self.assertEqual([(m["id"], m["parent"], m["root"], m["point"], m["fstype"]) for m in got],
                         [(22, 1, "/", "/", "ext4"), (90, 22, "/var/lib/arx falso", "/var/lib/arx", "ext4")])
        self.assertEqual(got[1]["dev"], os.makedev(254, 1))

    def test_without_the_descriptor_the_top_of_the_longest_point(self):
        table = [_mount(22, "/"), _mount(90, "/var/lib/arx", "/var/lib/arx", parent=22),
                 _mount(91, "/var/lib/arx", "/x", parent=90)]
        with mock.patch.object(config, "mount_at", lambda path, host=False, info=None: (None, None)):
            self.assertEqual(config.top_mount("/var/lib/arx/sub", table)["id"], 91)
            self.assertEqual(config.top_mount("/etc", table)["id"], 22)
            self.assertIsNone(config.top_mount("/etc", []))


class AnotherDirectoryOfTheSameDiskOverIt(tt._Places):
    """Otro directorio del mismo disco montado encima (mount --bind): el mismo dispositivo, otro montaje. Es «encima»:
    se juzga, se quita de delante en el propio espacio de montajes, no se toma y se dice; sin poder quitarlo, ni se lee
    ni se escribe ahí."""

    def setUp(self):
        self.src = None
        super().setUp()
        real = config._fs_id                                   # (el de _Places: otro dispositivo si «desmontado»)

        def seen(path):
            got = real(path)
            if got is not None and str(path) == self.s:
                got = dict(got, src=self.src or self.s)
            return got
        p = mock.patch.object(config, "_fs_id", seen)
        p.start()
        self.addCleanup(p.stop)
        config.remember_places({self.s: config._fs_id(self.s)}, [self.unit])
        self.addCleanup(config._places.update, held=[])
        self.addCleanup(config._rest_guard.update, roots=())
        self.addCleanup(config._cover_judged.update, at=float("-inf"), away=[])

    def bind(self):
        self.src = self.s + ".falso"                         # el mismo disco, otro directorio

    def detach(self, ok=True):
        def detach_over(path, want, tries=8):
            if ok:
                self.src = None
            return ok
        return mock.patch.object(selfprotect, "detach_over", detach_over)

    def test_it_is_over_it_not_replaced(self):
        before = dict(config.places_ref()[self.s])
        self.bind()
        self.assertEqual(config.places_differ(), [self.s])
        with self.detach():
            got = config.places_check()
        self.assertEqual((got["away"], got["covered"], got["replaced"]), ([], [self.s], []))
        self.assertEqual(config.places_ref()[self.s], before)               # no se toma

    def test_held_it_neither_takes_it_nor_writes_there(self):
        before = dict(config.places_ref()[self.s])
        self.bind()
        with self.detach(ok=False):
            self.assertEqual(config.places_away(), [self.s])
            self.assertEqual(config.places_ref()[self.s], before)           # tras el juicio, lo suyo
            self.assertEqual(config.places_away(), [self.s])                # y la vuelta siguiente, igual
        self.assertEqual(config.places_held(), [self.s])
        config.enforce_rest([self.s])
        with self.detach(ok=False), self.assertRaises(OSError) as cm:
            open(os.path.join(self.s, "nuevo.json"), "w")
        self.assertEqual(cm.exception.errno, errno.EROFS)
        self.assertFalse(os.path.exists(os.path.join(self.s, "nuevo.json")))

    def test_the_same_mount_with_another_directory_is_replaced(self):
        config.publish_places()
        os.rename(self.s, self.s + ".viejo")
        os.mkdir(self.s)                                       # el mismo montaje, otro inodo
        got = config.places_check()
        self.assertEqual((got["away"], got["covered"], got["replaced"]), ([], [], [self.s]))

    def test_the_system_still_sees_it(self):
        self.src = None
        with mock.patch.object(config, "place_src", lambda path, host=False, info=None:
                               self.s + ".falso" if host else self.s), \
                mock.patch.object(selfprotect, "host_dev", lambda path: config.places_ref()[self.s]["dev"]):
            self.assertEqual(selfprotect.host_covered(), [self.s])
        with mock.patch.object(config, "place_src", lambda path, host=False, info=None: self.s), \
                mock.patch.object(selfprotect, "host_dev", lambda path: config.places_ref()[self.s]["dev"]):
            self.assertEqual(selfprotect.host_covered(), [])

    def test_the_same_disk_for_the_system_too_is_over_it_not_an_old_view(self):
        before = dict(config.places_ref()[self.s])
        self.bind()
        dev = before["dev"]
        with mock.patch.object(selfprotect, "host_dev", lambda path: dev), \
                mock.patch.object(config, "place_src", lambda path, host=False, info=None: self.s + ".falso"), \
                self.detach(ok=True):
            self.assertEqual(config.places_away(), [])                     # quitado de delante, no «de antes»
        self.assertEqual(config.places_stale(), [])
        self.assertEqual(config.take_covered(), [self.s])
        with mock.patch.object(selfprotect, "host_dev", lambda path: dev), \
                mock.patch.object(config, "place_src", lambda path, host=False, info=None: self.s):
            self.assertTrue(selfprotect.host_sees_own(self.s, before))      # el sistema lo ve como era
        with mock.patch.object(selfprotect, "host_dev", lambda path: dev), \
                mock.patch.object(config, "place_src", lambda path, host=False, info=None: self.s + ".falso"):
            self.assertFalse(selfprotect.host_sees_own(self.s, before))

    def test_detach_goes_on_until_it_is_its_own_directory(self):
        want = dict(config.places_ref()[self.s])
        stack = [self.s + ".falso2", self.s + ".falso1"]
        self.src = stack[0]
        taken = []

        def umount(point):
            taken.append(point)
            stack.pop(0)
            self.src = stack[0] if stack else None
            return True
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: True), \
                mock.patch.object(config, "top_mount", lambda path, table=None, host=False: {"point": self.s}), \
                mock.patch.object(selfprotect, "_umount_detach", umount), \
                mock.patch.object(selfprotect.os, "access", lambda *a, **k: True):
            self.assertTrue(selfprotect.detach_over(self.s, want))
        self.assertEqual(taken, [self.s, self.s])


class OnlyInItsOwnMountNamespace(unittest.TestCase):
    """own_mount_ns: el espacio de montajes del proceso es otro que el del sistema (PID 1). Si no lo es, o no se sabe,
    detach_over no quita nada."""

    def stat(self, own, pid1):
        def fake(path, *a, **kw):
            if path == "/proc/self/ns/mnt":
                return os.stat_result((0, own, 0, 1, 0, 0, 0, 0, 0, 0))
            if path == "/proc/1/ns/mnt":
                if pid1 is None:
                    raise PermissionError(errno.EACCES, "no")
                return os.stat_result((0, pid1, 0, 1, 0, 0, 0, 0, 0, 0))
            raise FileNotFoundError(path)
        return mock.patch.object(selfprotect.os, "stat", fake)

    def test_by_the_inode_of_the_namespace(self):
        with self.stat(4026532001, 4026531840):
            self.assertTrue(selfprotect.own_mount_ns())
        with self.stat(4026531840, 4026531840):
            self.assertFalse(selfprotect.own_mount_ns())
        with self.stat(4026532001, None):
            self.assertFalse(selfprotect.own_mount_ns())

    def test_in_the_systems_namespace_nothing_is_taken_off(self):
        with self.stat(4026531840, 4026531840), \
                mock.patch.object(selfprotect, "_umount_detach", lambda point: self.fail("el del sistema, no")):
            self.assertFalse(selfprotect.detach_over("/var/lib/arx", {"dev": 1, "fsid": 1}))


class AVerdictOnlyDeniesAgain(tt._Places):
    """_cover_check: un «fuera» de hace menos de un segundo niega otra vez sin juzgar; un «dentro» no sirve para un
    «fuera» nuevo, que se juzga en el momento."""

    def setUp(self):
        super().setUp()
        self.addCleanup(config._rest_guard.update, roots=())
        self.addCleanup(config._cover_judged.update, at=float("-inf"), away=[])
        config._cover_judged.update(at=float("-inf"), away=[])
        config.enforce_rest([self.s])
        self.target = os.path.join(self.s, "x.json")

    def check(self, raw, judged, calls):
        def away():
            calls.append(1)
            return list(judged)
        with mock.patch.object(config, "_raw_away", lambda: list(raw)), \
                mock.patch.object(config, "places_away", away):
            config._cover_check("open", (self.target, "w"))

    def test_a_clean_verdict_does_not_cover_a_new_away(self):
        calls = []
        self.check([self.s], [], calls)                      # juzgado: quitado de delante
        with self.assertRaises(OSError) as cm:
            self.check([self.s], [self.s], calls)            # otra vez encima, en el mismo segundo: se juzga
        self.assertEqual(cm.exception.errno, errno.EROFS)
        self.assertEqual(len(calls), 2)

    def test_an_away_verdict_denies_again_without_judging_for_a_second(self):
        calls = []
        with self.assertRaises(OSError):
            self.check([self.s], [self.s], calls)
        with self.assertRaises(OSError):
            self.check([self.s], [], calls)                  # sin preguntar otra vez
        self.assertEqual(len(calls), 1)
        config._cover_judged["at"] -= 1.5                    # pasado el segundo, se juzga
        self.check([self.s], [], calls)
        self.assertEqual(len(calls), 2)

    def test_the_verdict_only_counts_for_what_it_judged(self):
        calls = []
        other = os.path.join(self.d, "otro")
        config._cover_judged.update(at=time.monotonic(), away=[other])
        self.check([self.s], [], calls)                      # lo guardado era de otro directorio: se juzga
        self.assertEqual(len(calls), 1)

    def test_nothing_away_nothing_judged(self):
        calls = []
        self.check([], [self.s], calls)
        self.assertEqual(calls, [])


class WhatIsWrittenThroughADescriptorGoesToTheMountOfNow(t._Clean):
    """Lo que se escribe relativo a un descriptor va al montaje que tiene ahora el directorio de Arx: un descriptor de
    otro sistema de ficheros, o de otro montaje (uno abierto sobre lo de encima antes de quitarlo), no escribe."""

    def setUp(self):
        super().setUp()
        self.addCleanup(config._rest_guard.update, roots=())
        self.addCleanup(config._cover_judged.update, at=float("-inf"), away=[])
        self.addCleanup(config.forget_places)
        self.root = os.path.realpath(os.path.join(self.d, "estado"))
        os.makedirs(self.root)
        config.enforce_rest([self.root])

    def other_fs_fd(self):
        fd = os.open("/dev", os.O_RDONLY)
        self.addCleanup(os.close, fd)
        if os.fstat(fd).st_dev == os.stat(self.root).st_dev:
            self.skipTest("/dev y el temporal, en el mismo sistema de ficheros")
        return fd

    def test_a_descriptor_on_another_filesystem_does_not_write(self):
        fd = self.other_fs_fd()
        with self.assertRaises(OSError) as cm:
            config.write_check(os.path.join(self.root, "x"), fd)
        self.assertEqual(cm.exception.errno, errno.EROFS)
        real = os.readlink

        def readlink(path, *a, **kw):
            return self.root if str(path) == f"/proc/self/fd/{fd}" else real(path, *a, **kw)
        with mock.patch.object(config.os, "readlink", readlink), self.assertRaises(OSError):
            config._cover_check("os.rename", (os.path.join(self.root, "y"), "x", None, fd))

    def test_a_descriptor_of_another_mount_does_not_write(self):
        dfd = os.open(self.root, os.O_RDONLY)
        self.addCleanup(os.close, dfd)
        ids = iter([7, 8])
        with mock.patch.object(config, "mnt_id", lambda fd: next(ids)), self.assertRaises(OSError):
            config.write_check(os.path.join(self.root, "x"), dfd)
        with mock.patch.object(config, "mnt_id", lambda fd: 7):
            config.write_check(os.path.join(self.root, "x"), dfd)        # el mismo montaje: escribe

    def test_the_common_writers_look_at_the_descriptor(self):
        from arx.modules import recovery, safepath
        target = os.path.join(self.root, "f")
        src = os.path.join(self.d, "src")
        with open(src, "wb") as f:
            f.write(b"x")
        with mock.patch.object(config, "_fd_in_place", lambda fd, path: False):
            self.assertFalse(safepath.write_file(target, b"x", 0o600))
            self.assertEqual(safepath.replace_file(target, b"x", 0o600), "error")
            self.assertFalse(recovery._restore_one(src, None, target))
        self.assertEqual(os.listdir(self.root), [])
        self.assertTrue(safepath.write_file(target, b"x", 0o600))

    def test_the_export_file_looks_at_its_descriptor_before_each_write(self):
        from arx.export import transports
        path = os.path.join(self.root, "export", "arx.jsonl")
        out = transports.JsonFile(path)
        self.addCleanup(out.close)
        with mock.patch.object(config, "_fd_in_place", lambda fd, p: False), \
                self.assertRaises(transports.Transient):
            out.write([b"{}\n"])
        self.assertFalse(os.path.exists(path) and os.path.getsize(path))
        out.write([b'{"a": 1}\n'])
        with mock.patch.object(config, "_fd_in_place", lambda fd, p: False), \
                self.assertRaises(transports.Transient):
            out.write([b'{"b": 2}\n'])                          # el descriptor abierto ya no es el de ahora
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b'{"a": 1}\n')

    def test_what_is_mounted_inside_it_on_purpose_keeps_its_writes(self):
        fd = self.other_fs_fd()
        os.symlink("/dev", os.path.join(self.root, "dentro"))        # otro sistema de ficheros dentro de su directorio
        config.write_check(os.path.join(self.root, "dentro", "x"), fd)   # el de ese directorio, ahora: escribe

    def test_outside_arxs_directories_nothing_is_looked_at(self):
        fd = self.other_fs_fd()
        config.write_check(os.path.join(self.d, "fuera", "x"), fd)


class TheExpectedMountByWhatItIs(tt._Places):
    """Un montaje esperado (/etc/fstab lo declara y aún no estaba) se sigue si lo que llega a su punto es lo que fstab
    dice: su origen y su tipo. Otra cosa en ese punto es «encima»: no se toma y lo esperado sigue esperándose."""

    def setUp(self):
        super().setUp()
        self.addCleanup(config._places.update, held=[])
        self.point = "/var/lib/arx"
        self.entry = {"point": self.point, "spec": "/dev/vdb1", "type": "ext4"}
        config.remember_places(None, [self.unit], [self.entry])
        p = mock.patch.object(sdbus, "show_many", lambda names, props, path=None:
                              {u: {"ActiveState": "active"} for u in names})
        p.start()
        self.addCleanup(p.stop)

    def arrives(self, source, fstype="ext4"):
        top = _mount(95, self.point, fstype=fstype, source=source)
        return mock.patch.object(config, "top_mount", lambda path, table=None, host=False: top)

    def test_what_fstab_says_is_followed(self):
        self.away = True
        with self.arrives("/dev/vdb1"):
            self.assertEqual(config.places_away(), [])
        self.assertEqual(config.places_expected(), [])
        self.assertEqual(config.take_covered(), [])

    def test_anything_else_at_that_point_is_over_it(self):
        before = dict(config.places_ref()[self.s])
        self.away = True
        detached = []

        def detach(path, want, tries=8):
            detached.append(path)
            return False
        with self.arrives("tmpfs", "tmpfs"), mock.patch.object(selfprotect, "detach_over", detach):
            self.assertEqual(config.places_away(), [self.s])
        self.assertEqual(detached, [self.s])
        self.assertEqual(config.places_expected(), [self.entry])
        self.assertEqual(config.places_ref()[self.s], before)
        self.assertEqual(config.take_covered(), [self.s])

    def test_the_source_and_the_type(self):
        m = _mount(95, self.point, source="/dev/vdb1")
        self.assertTrue(selfprotect.fstab_matches(self.entry, m))
        self.assertFalse(selfprotect.fstab_matches(self.entry, dict(m, source="/dev/vdc1")))
        self.assertFalse(selfprotect.fstab_matches(self.entry, dict(m, fstype="xfs")))
        self.assertTrue(selfprotect.fstab_matches(dict(self.entry, type="auto"), dict(m, fstype="xfs")))
        nfs = {"point": self.point, "spec": "nas:/arx", "type": "nfs"}
        self.assertTrue(selfprotect.fstab_matches(nfs, dict(m, fstype="nfs4", source="nas:/arx")))
        self.assertFalse(selfprotect.fstab_matches(nfs, dict(m, fstype="nfs4", source="otro:/arx")))

    def test_by_uuid_and_by_image(self):
        m = _mount(95, self.point, source="/dev/vdb1")
        real = os.path.realpath

        def realpath(p, *a, **kw):
            return "/dev/vdb1" if p == "/dev/disk/by-uuid/1234" else real(p, *a, **kw)
        with mock.patch.object(selfprotect.os.path, "realpath", realpath):
            self.assertTrue(selfprotect.fstab_matches({"point": self.point, "spec": "UUID=1234", "type": "ext4"}, m))
            self.assertFalse(selfprotect.fstab_matches({"point": self.point, "spec": "UUID=9999", "type": "ext4"}, m))
        img = os.path.join(self.d, "arx.img")
        open(img, "w").close()
        backing = os.path.join(self.d, "backing")
        with open(backing, "w") as f:
            f.write(img + "\n")
        real_open = open

        def fake_open(p, *a, **kw):
            return real_open(backing, *a, **kw) if p == "/sys/block/loop7/loop/backing_file" else real_open(p, *a, **kw)
        with mock.patch("builtins.open", fake_open):
            self.assertTrue(selfprotect.fstab_matches({"point": self.point, "spec": img, "type": "ext4"},
                                                      dict(m, source="/dev/loop7")))
            self.assertFalse(selfprotect.fstab_matches({"point": self.point, "spec": img, "type": "ext4"}, m))

    def test_without_its_source_it_is_read_from_fstab(self):
        fstab = os.path.join(self.d, "fstab")
        with open(fstab, "w") as f:
            f.write("# comentario\n/dev/vdb1 /var/lib/arx ext4 defaults,nofail 0 2\n")
        m = _mount(95, self.point, source="/dev/vdb1")
        with mock.patch.object(selfprotect, "FSTAB", fstab):
            self.assertTrue(selfprotect.fstab_matches({"point": self.point}, m))
            self.assertFalse(selfprotect.fstab_matches({"point": "/var/log/arx"}, m))

    def test_what_fstab_declares_is_remembered_with_its_source(self):
        fstab, info = os.path.join(self.d, "fstab"), os.path.join(self.d, "mountinfo")
        with open(fstab, "w") as f:
            f.write("UUID=1234 /var/lib/arx ext4 nofail 0 2\nnas:/x /var/log nfs4 _netdev 0 0\n"
                    "/dev/vdc1 /srv ext4 defaults 0 2\n")
        with open(info, "w") as f:
            f.write("22 1 254:1 / / rw - ext4 /dev/vda1 rw\n")
        with mock.patch.object(selfprotect, "FSTAB", fstab), mock.patch.object(selfprotect, "MOUNTINFO", info), \
                mock.patch.object(selfprotect, "_chase", os.path.normpath):
            got = selfprotect.fstab_to_come(["/var/lib/arx", "/var/log/arx"])
        self.assertEqual(got, [{"point": "/var/lib/arx", "spec": "UUID=1234", "type": "ext4", "opts": "nofail"},
                               {"point": "/var/log", "spec": "nas:/x", "type": "nfs4", "opts": "_netdev"}])


class TheGatesViewWhenItsDirectoryIsGone(tt._Places):
    """El directorio de estado del gate, quitado del todo (aún sin volver a crear): vista perdida, y vuelve a arrancar
    a los VIEW_LOST_S."""

    def test_a_missing_state_directory_is_a_lost_view(self):
        clock = [1000.0]
        real_stat = os.stat

        def stat(path, *a, **kw):
            if str(path) == self.s:
                raise FileNotFoundError(errno.ENOENT, "no está", path)
            return real_stat(path, *a, **kw)
        with mock.patch.object(config, "existing_state_dir", lambda: self.s), \
                mock.patch.object(selfprotect.os, "stat", stat), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            self.k._watch_own_view()
            clock[0] += selfprotect.VIEW_LOST_S + 1
            self.k._watch_own_view()
        self.assertTrue(self.k.restart_needed)
        self.assertEqual([e["path"] for e in self.events("self_state_view")], [self.s])


class AStopForAShutdownThatDidNotHappen(t._Clean):
    """ExecStopPost con el sistema parándose lo anota en bajo, deja su marca en /run y pone una comprobación a los 10
    min sin dependencias por defecto. Si el arranque es el mismo y el sistema ya no se para, ese apagado no ocurrió:
    crítico, con aviso, una vez."""

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(self.d, "run"),
                                         "ARX_STATE_DIR": os.path.join(self.d, "s")})
        p.start()
        self.addCleanup(p.stop)
        self.recorded, self.told, self.ran = [], [], []
        self.boot, self.soft, self.state, self.active = "arranque-1", 0, "running", "inactive"
        from arx.modules import response, witness
        for p in (mock.patch.object(response, "record", lambda ev, **k: self.recorded.append(ev)),
                  mock.patch.object(service, "_notify_and_record", lambda *a, **k: self.told.append(a)),
                  mock.patch.object(service, "_final_beat", lambda why: None),
                  mock.patch.object(service, "_restart_job", lambda: False),
                  mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "no")),
                  mock.patch.object(witness, "pause_info", lambda: None),
                  mock.patch.object(selfprotect, "_boot_id", lambda: self.boot),
                  mock.patch.object(sdbus, "manager_property", lambda name, path=None:
                                    {"SoftRebootsCount": self.soft, "SystemState": self.state}.get(name)),
                  mock.patch.object(sdbus, "show", lambda unit, props, path=None: {"ActiveState": self.active}),
                  mock.patch.object(service.runcmd, "tool", lambda name: "/usr/bin/" + name),
                  mock.patch.object(service.runcmd, "run", self.cmd)):
            p.start()
            self.addCleanup(p.stop)

    def cmd(self, argv, **kw):
        self.ran.append(list(argv))
        out = "stopping\n" if argv[:2] == ["systemctl", "is-system-running"] else ""
        return mock.Mock(stdout=out, returncode=0)

    def stop(self):
        self.assertEqual(service.stopped(env={"SERVICE_RESULT": "success", "EXIT_CODE": "exited",
                                              "EXIT_STATUS": "0"}), 0)

    def mark(self):
        return config.read_json(service._stop_mark(), {}) or None

    def test_the_stop_leaves_its_mark_and_the_check_in_ten_minutes(self):
        self.stop()
        self.assertEqual([e["sev"] for e in self.recorded], ["low"])
        self.assertEqual([(e["stop"], e["boot"], e["soft"]) for e in self.recorded], [("shutdown", "arranque-1", 0)])
        self.assertEqual(self.told, [])
        m = self.mark()
        self.assertEqual((m["boot"], m["soft"]), ("arranque-1", 0))
        runs = [a for a in self.ran if a[0].endswith("systemd-run")]
        self.assertEqual(len(runs), 1)
        self.assertIn("--on-active=600s", runs[0])
        self.assertIn("--timer-property=DefaultDependencies=no", runs[0])
        self.assertIn("--property=DefaultDependencies=no", runs[0])
        self.assertEqual(runs[0][-2:], ["service", "shutdown-check"])

    def test_the_guard_back_in_the_same_boot_says_so_once(self):
        self.stop()
        self.recorded.clear()
        self.assertEqual(service.shutdown_stop_check(at_start=True), 1)
        self.assertEqual([(e["kind"], e["sev"]) for e in self.recorded], [("self_stopped", "crit")])
        self.assertIn("no ocurrió", self.recorded[0]["detail"])
        self.assertIn("vuelve a estar en marcha", self.recorded[0]["detail"])
        self.assertEqual(len(self.told), 1)
        self.assertIsNone(self.mark())
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)   # una vez

    def test_after_the_reboot_nothing_is_said(self):
        self.stop()
        self.recorded.clear()
        self.boot = "arranque-2"
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)
        self.assertEqual((self.recorded, self.told), ([], []))
        self.assertIsNone(self.mark())

    def test_after_a_soft_reboot_nothing_is_said(self):
        self.stop()
        self.recorded.clear()
        self.soft = 1                                          # el mismo boot_id, otra cuenta de soft-reboots
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)
        self.assertEqual((self.recorded, self.told), ([], []))

    def test_still_stopping_it_waits_and_checks_again(self):
        self.stop()
        self.recorded.clear()
        self.ran.clear()
        self.state = "stopping"
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)     # el guardián, arrancado a mitad
        self.assertEqual(self.ran, [])
        self.assertEqual(service.shutdown_stop_check(), 0)                  # el temporizador: otra vez en 10 min
        self.assertEqual(len([a for a in self.ran if a[0].endswith("systemd-run")]), 1)
        self.assertIsNotNone(self.mark())
        self.assertEqual(self.recorded, [])

    def test_ten_minutes_later_with_arx_still_stopped(self):
        self.stop()
        self.recorded.clear()
        self.state, self.active = "degraded", "inactive"
        self.assertEqual(service.shutdown_stop_check(), 1)
        self.assertEqual([e["sev"] for e in self.recorded], ["crit"])
        self.assertIn("sigue parado", self.recorded[0]["detail"])
        self.assertEqual(len(self.told), 1)
        self.assertIsNone(self.mark())

    def test_the_guard_waits_for_the_system_to_leave_stopping(self):
        self.stop()
        self.recorded.clear()
        states = iter(["stopping", "stopping", "running"])
        with mock.patch.object(sdbus, "manager_property", lambda name, path=None:
                               next(states) if name == "SystemState" else self.soft), \
                mock.patch.object(service.time, "sleep", lambda s: None):
            self.assertEqual(service.shutdown_stop_check(at_start=True, wait_s=60), 1)
        self.assertEqual([e["sev"] for e in self.recorded], ["crit"])

    def test_the_last_stop_is_read_from_the_end_of_the_log(self):
        from arx.modules import response
        path = response._incidents_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            for e in ({"kind": "self_stopped", "sev": "low", "stop": "shutdown", "boot": "a"},
                      {"kind": "incident", "sev": "low", "detail": "self_stopped no es esto"},
                      {"kind": "self_stopped", "sev": "crit", "stop": "shutdown_not_done", "boot": "a"},
                      {"kind": "incident", "sev": "high"}):
                f.write(json.dumps(e) + "\n")
        self.assertEqual(service._last_stop_record()["stop"], "shutdown_not_done")
        with mock.patch.object(service, "LAST_STOP_TAIL", 60):
            self.assertIsNone(service._last_stop_record())          # fuera de lo que se lee

    def test_without_its_mark_the_check_says_nothing(self):
        self.assertEqual(service.shutdown_stop_check(), 0)
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)
        self.assertEqual(self.recorded, [])

    def test_systemd_runs_it_as_a_service_action(self):
        from arx import cli
        seen = []
        with mock.patch.object(service, "shutdown_stop_check", lambda at_start=False: seen.append(at_start) or 0):
            self.assertEqual(service.run("shutdown-check"), 0)
        self.assertEqual(seen, [False])
        self.assertEqual(cli.build_parser().parse_args(["service", "shutdown-check"]).saction, "shutdown-check")


class TheGuardLooksWhenItStarts(t._Clean):
    """El guardián del servicio, al arrancar sin un apagado en curso, mira si se paró por un apagado que no ocurrió."""

    def test_the_check_runs_at_start(self):
        seen, quiet = [], []

        class Stop(Exception):
            pass

        def stop(*a, **kw):
            raise Stop()
        with mock.patch.object(guard.config, "load_config", lambda: {"x": 1}), \
                mock.patch.object(guard.response, "_is_linux_root", lambda: True), \
                mock.patch.object(guard, "_quietly", lambda fn, default: quiet.append(fn) or default), \
                mock.patch.object(guard.config, "config_after_places", lambda load=None, fallback=None: fallback), \
                mock.patch.object(guard.threading, "Thread", lambda target, args=(), **kw:
                                  mock.Mock(start=lambda: target(*args))), \
                mock.patch.object(guard.config, "degrade_when_unwritable", stop), \
                mock.patch.object(service, "shutdown_stop_check", lambda at_start=False, **kw: seen.append(at_start)):
            with self.assertRaises(Stop):
                guard.run(interval=30, enforce=False)
            for fn in quiet:
                if "shutdown_stop_check" in getattr(getattr(fn, "__code__", None), "co_names", ()):
                    fn()
        self.assertEqual(seen, [True])


class WhenTheShutdownItFoundIsOver(unittest.TestCase):
    """El guardián que arrancó con un apagado en curso: cuando se cancela, mira también el apagado por el que se paró
    Arx (_shutdown_check_soon); mientras sigue, no."""

    def test_it_looks_once_it_is_over(self):
        seen = []

        class Wait:
            def __init__(self, over):
                self.v = over

            def over(self):
                return self.v
        with mock.patch.object(guard, "_shutdown_check_soon", lambda: seen.append(1)):
            self.assertTrue(guard._still_pending(True, Wait(False), True))
            self.assertEqual(seen, [])
            self.assertFalse(guard._still_pending(True, Wait(True), True))
            self.assertEqual(seen, [1])
            self.assertFalse(guard._still_pending(True, Wait(True), False))       # fuera del servicio, no
            self.assertFalse(guard._still_pending(False, Wait(True), True))
            self.assertEqual(seen, [1])


class WhatIsAcceptedInsideItsDirectories(unittest.TestCase):
    """accept_inner: lo montado dentro que /etc/fstab declara se acepta por su identidad entera (mnt_id, punto, origen
    y tipo); y la recuperación monta sus versiones fuera de los directorios de Arx (en /run)."""

    def setUp(self):
        self.addCleanup(lambda: config._inner.update(accepted=set()))

    def test_by_its_whole_identity(self):
        m = _mount(9, "/var/lib/arx/vault", parent=5, source="/dev/vdc1")
        table = [_mount(1, "/"), _mount(5, "/var/lib/arx", parent=1), m]
        with mock.patch.object(config, "mount_table", lambda info=None: list(table)):
            self.assertEqual(config.inner_foreign("/var/lib/arx"), [m])
            config.accept_inner(m)
            self.assertEqual(config.inner_foreign("/var/lib/arx"), [])
            table[2] = dict(m, source="/dev/otro")                     # el mismo número, otro montaje
            self.assertEqual([x["id"] for x in config.inner_foreign("/var/lib/arx")], [9])
            self.assertEqual(len(config.inner_foreign("/var/lib/arx", own=False)), 1)

    def test_the_recovery_view_is_mounted_in_run(self):
        from arx.modules import recovery
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        ran = []
        with mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(d, "run")}), \
                mock.patch.object(recovery, "_run", lambda argv, **kw: ran.append(argv) or (0, "")):
            with recovery._View({"kind": "lvm-thin", "vg": "vg0", "fstype": "ext4"}, "arx-20261221T000000") as v:
                mnt = v.mnt
        self.assertTrue(mnt.startswith(os.path.join(d, "run", "recovery-mnt")))
        self.assertIn(["umount", mnt], ran)


class TheGateStopsAfterTheGuard(unittest.TestCase):
    """La unidad del gate arranca antes que arx.service y, por eso, para después (también en un apagado): el gate sigue
    ahí cuando la parada de arx.service le pide algo."""

    def test_its_unit_orders_it_before_the_guard(self):
        from arx.modules import gate
        lines = gate.unit_text("/usr/bin/arx").splitlines()
        self.assertIn("arx.service", [u for line in lines if line.startswith("Before=") for u in line[7:].split()])


class TheStopAnchor(t._Clean):
    """La parada del guardián por un apagado, anclada por el gate en el conjunto fijado (mapa «anchors», opcional como
    «episode»): el número de su línea sellada y sha256(cabeza ‖ boot_id), con la cuenta de soft-reboots."""

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                         "ARX_RUN_DIR": os.path.join(self.d, "run")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))

    def line(self, seq, **kw):
        from arx.modules import logchain, response
        body = {"at": "2026-12-21T10:00:00+00:00", "kind": "self_stopped", "sev": "low", "stop": "shutdown",
                **kw, logchain.FIELD: {"seq": seq, "ep": 0, "prev": "x", "mac": "y"}}
        with open(response._incidents_path(), "a") as f:
            f.write(json.dumps(body) + "\n")
        return logchain.head_of(body)

    def test_the_map_is_optional_and_kept_in_ids(self):
        from arx.modules import bpflsm
        self.assertIn("anchors", bpflsm.SEC_OPTIONAL)
        self.assertIn("anchors", bpflsm.SEC_RDONLY_PROG)
        self.assertEqual(bpflsm.SEC_MAP_SPECS["anchors"][:2], (16, 40))
        self.assertEqual(bpflsm.anchor_key(1, 2, 3), struct.pack("<IIQ", 1, 2, 3))
        sec = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        sec.fds, sec.ids = {"ids": 9}, {"who": 1, "anchors": 2, "g_x": 3}
        gone = []
        with mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, n: {struct.pack("<I", i): b"" for i in (1, 2, 3)}), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: gone.append(struct.unpack("<I", k)[0])):
            sec.prune_ids()
        self.assertEqual(gone, [3])                          # el del conjunto se queda

    def test_its_line_is_found_by_number(self):
        head = self.line(7, boot="b1")
        self.line(8)
        got = selfprotect.incident_line(7)
        self.assertEqual((got["head"], got["stop"]), (head, "shutdown"))
        self.assertIsNone(selfprotect.incident_line(99))
        self.assertNotEqual(selfprotect.stop_digest(head, "b1"), selfprotect.stop_digest(head, "b2"))

    def test_the_gate_anchors_only_the_stop_posts_own_line(self):
        old = self.line(6, boot="b1")
        head = self.line(7, boot="b1")
        put = []
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = SimpleNamespace(anchor_put=lambda *a, **kw: put.append((a, kw)) or True)
        with mock.patch.object(selfprotect, "verified_stop_post", lambda pid, pidfd=None, accepted=None: pid == 42), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"), \
                mock.patch.object(sdbus, "manager_property", lambda name, path=None: 3):
            self.assertEqual(k._stop_anchor({"seq": 7, "head": head}, 99)["why"], "peer")
            self.assertEqual(k._stop_anchor({"seq": 7, "head": "otra"}, 42)["why"], "line")
            self.assertEqual(k._stop_anchor({"seq": 6, "head": old}, 42)["why"], "line")     # no es la última
            self.assertTrue(k._stop_anchor({"seq": 7, "head": head}, 42)["ok"])
        with mock.patch.object(selfprotect, "verified_stop_post", lambda pid, pidfd=None, accepted=None: True), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b2"):
            self.assertEqual(k._stop_anchor({"seq": 7, "head": head}, 42)["why"], "line")     # de otro arranque
        (args, kw), = put
        self.assertEqual(args[:3], (1, 3, 7))
        self.assertEqual(args[4], selfprotect.stop_digest(head, "b1"))
        self.assertTrue(kw.get("only"))

    def test_it_asks_what_the_gates_signer_asks(self):
        """A2 de rev-ancla: el mismo criterio que el firmante del gate (verified_stop_post), con el pidfd de la conexión
        y los topes aceptados (su drop-in no cuenta como ajeno)."""
        import threading
        head = self.line(7, boot="b1")
        asked = []
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = SimpleNamespace(anchor_put=lambda *a, **kw: True)
        k.auth = {"unit_limits": {"arx.service": {"MemoryMax": "768M"}}}
        k._tl = threading.local()
        k._tl.peer = (42, 77)
        with mock.patch.object(selfprotect, "verified_stop_post",
                               lambda pid, pidfd=None, accepted=None: asked.append((pid, pidfd, accepted)) or True), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"), \
                mock.patch.object(sdbus, "manager_property", lambda name, path=None: 0):
            self.assertTrue(k._stop_anchor({"seq": 7, "head": head}, 42)["ok"])
            k._stop_anchor({"seq": 7, "head": head}, 43)
        self.assertEqual(asked, [(42, 77, {"arx.service": {"MemoryMax": "768M"}}),
                                 (43, None, {"arx.service": {"MemoryMax": "768M"}})])

    def test_only_a_stop_for_a_shutdown(self):
        head = self.line(7, boot="b1", stop="manual")
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = SimpleNamespace(anchor_put=lambda *a, **kw: self.fail("no se ancla"))
        with mock.patch.object(selfprotect, "verified_stop_post", lambda pid, pidfd=None, accepted=None: True), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"):
            self.assertEqual(k._stop_anchor({"seq": 7, "head": head}, 42)["why"], "line")

    def test_seen_is_its_own_kind_and_only_from_the_guard(self):
        from arx.modules import bpflsm
        put = []
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        k.sec = SimpleNamespace(anchor_put=lambda *a, **kw: put.append(a) or True)
        k.sec = None
        with mock.patch.object(selfprotect, "is_service", lambda pid: pid == 500), \
                mock.patch.object(k, "_stop_anchor_seen", lambda req: put.append(("seen", req)) or {"ok": True}):
            k._dispatch("stop_anchor_seen", {"seq": 7, "aux": 0, "digest": "ab"}, 777)
            self.assertEqual(put, [])                                               # de otro, nada
            self.assertTrue(k._dispatch("stop_anchor_seen", {"seq": 7, "aux": 0, "digest": "ab"}, 500)["ok"])
        self.assertEqual(len(put), 1)
        put.clear()
        k.sec = SimpleNamespace(anchor_put=lambda *a, **kw: put.append(a) or True)
        self.assertTrue(k._stop_anchor_seen({"seq": 7, "aux": 0, "digest": "ab"})["ok"])
        self.assertEqual(put[0][:3], (bpflsm.ANCHOR_STOP_SEEN, 0, 7))

    def test_the_stop_post_asks_to_anchor_its_line(self):
        from arx.modules import response, witness
        anchored = []
        with mock.patch.object(response, "record", lambda ev, **k: {"seq": 9, "head": "h9"}), \
                mock.patch.object(service, "_anchor_stop", lambda info: anchored.append(info)), \
                mock.patch.object(service, "_mark_shutdown_stop", lambda why: None), \
                mock.patch.object(service, "_final_beat", lambda why: None), \
                mock.patch.object(service, "_restart_job", lambda: False), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "no")), \
                mock.patch.object(witness, "pause_info", lambda: None), \
                mock.patch.object(service.runcmd, "run", lambda argv, **kw: mock.Mock(
                    stdout="stopping\n" if argv[:2] == ["systemctl", "is-system-running"] else "", returncode=0)):
            self.assertEqual(service.stopped(env={"SERVICE_RESULT": "success", "EXIT_CODE": "exited",
                                                  "EXIT_STATUS": "0"}), 0)
        self.assertEqual(anchored, [{"seq": 9, "head": "h9"}])

    def test_the_stop_post_asks_again_while_the_socket_is_busy(self):
        answers = iter([None, None, {"ok": True}])
        asked = []
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: asked.append(req) or next(answers)), \
                mock.patch.object(service.time, "sleep", lambda s: None):
            service._anchor_stop({"seq": 7, "head": "h"})
        self.assertEqual(len(asked), 3)
        self.assertEqual(asked[0], {"op": "stop_anchor", "seq": 7, "head": "h"})

    SET, OTHER = "/sys/fs/bpf/arx/arx-sec-100", "/sys/fs/bpf/arx/arx-sec-999"

    def anchor(self, aid, head, boot="b1", kind=None, aux=0, at=None, where=None):
        from arx.modules import bpflsm
        return {"kind": bpflsm.ANCHOR_STOP_SHUTDOWN if kind is None else kind, "aux": aux, "id": aid,
                "at": time.time() if at is None else at, "digest": selfprotect.stop_digest(head, boot) if head else None,
                "set": where or self.SET}

    def check(self, anchors, mark=True, registered=(), arx=None, recorded=None):
        from arx.modules import bpflsm, response
        self.asked, self.recorded = [], []
        os.makedirs(os.path.join(self.d, "run"), exist_ok=True)
        if mark:
            config.write_json(service._stop_mark(), {"boot": "b1", "soft": 0, "at": time.time()})

        def ask(req, timeout=3.0):
            self.asked.append(req)
            return {"set": self.SET} if req.get("op") == "secrets_state" else {"ok": True}
        with mock.patch.object(bpflsm, "anchor_entries", lambda root=None: list(anchors)), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: [self.SET, self.OTHER]), \
                mock.patch.object(selfprotect, "_guard_registered", lambda path: path in registered), \
                mock.patch.object(selfprotect, "gate_record", lambda: {"name": "x"}), \
                mock.patch.object(selfprotect, "recorded_set_ok",
                                  lambda path, rec: None if path in (recorded or (self.SET,)) else "not the recorded set"), \
                mock.patch.object(selfprotect, "_arx_sets",
                                  lambda sets: [p for p in sets if p in (arx or (self.SET, self.OTHER))]), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"), \
                mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(sdbus, "manager_property", lambda name, path=None:
                                  {"SoftRebootsCount": 0, "SystemState": "running"}.get(name)), \
                mock.patch.object(sdbus, "show", lambda unit, props, path=None: {"ActiveState": "active"}), \
                mock.patch.object(service, "_notify_and_record", lambda *a, **k: None), \
                mock.patch.object(response, "record", lambda ev, **k: self.recorded.append(ev) or {}):
            return service.shutdown_stop_check(at_start=True)

    def test_said_once_it_is_marked_as_seen(self):
        head = self.line(7, boot="b1")
        self.assertEqual(self.check([self.anchor(7, head)]), 1)
        self.assertEqual([e["kind"] for e in self.recorded], ["self_stopped"])      # la línea está: sin más avisos
        self.assertEqual(self.asked[-1]["op"], "stop_anchor_seen")
        self.assertEqual((self.asked[-1]["seq"], self.asked[-1]["aux"]), (7, 0))

    def test_without_mark_or_line_the_anchor_says_both(self):
        self.assertEqual(self.check([self.anchor(7, "cabeza que ya no está")], mark=False), 1)
        self.assertEqual([(e["kind"], e["sev"]) for e in self.recorded], [("self_stopped", "crit"),
                                                                             ("self_tamper", "crit")])

    def test_a_line_with_that_number_but_another_head_is_cut(self):
        self.line(7, boot="b1")
        self.assertEqual(self.check([self.anchor(7, "otra cabeza")], mark=False), 1)
        self.assertEqual([e["kind"] for e in self.recorded], ["self_stopped", "self_tamper"])

    def test_seen_means_nothing_is_said_again(self):
        from arx.modules import bpflsm
        head = "cabeza de una línea que ya se dijo"
        seen = self.anchor(7, head, kind=bpflsm.ANCHOR_STOP_SEEN)
        self.assertEqual(self.check([self.anchor(7, head), seen], mark=False), 0)
        self.assertEqual(self.recorded, [])

    def test_another_soft_reboot_is_another_boot(self):
        self.assertEqual(self.check([self.anchor(7, "x", aux=5)], mark=False), 0)
        self.assertEqual(self.recorded, [])

    def test_one_of_an_earlier_soft_reboot_does_not_disagree_with_this_one(self):
        """a10: la de un soft-reboot anterior (su línea ya no está) junto a la de ahora: solo cuenta la de ahora."""
        head = self.line(7, boot="b1")
        old = self.anchor(3, "cabeza de antes del soft-reboot", aux=4, at=time.time() - 600)
        self.assertEqual(self.check([self.anchor(7, head), old], mark=False), 1)
        self.assertEqual([e["kind"] for e in self.recorded], ["self_stopped"])

    def test_a_seen_only_counts_from_its_own_set(self):
        from arx.modules import bpflsm
        head = "cabeza de la parada"
        # de otro conjunto de Arx donde el guardián no está registrado y que su gate no tiene: no apaga nada
        other_seen = self.anchor(7, head, kind=bpflsm.ANCHOR_STOP_SEEN, where=self.OTHER)
        self.assertEqual(self.check([self.anchor(7, head), other_seen], mark=False), 1)
        # del que tiene su gate, o de uno donde el guardián está registrado, sí
        own_seen = self.anchor(7, head, kind=bpflsm.ANCHOR_STOP_SEEN)
        self.assertEqual(self.check([self.anchor(7, head), own_seen], mark=False), 0)
        self.assertEqual(self.check([self.anchor(7, head), other_seen], mark=False, registered=(self.OTHER,),
                                    recorded=(self.SET, self.OTHER)), 0)
        # P1 de rev-pinancla (p6a): uno donde el guardián está registrado pero que no es el que anotó el gate, no
        self.assertEqual(self.check([self.anchor(7, head), other_seen], mark=False, registered=(self.OTHER,)), 1)

    def test_only_the_anchors_of_a_set_of_arx(self):
        fake = self.anchor(8, None, at=time.time() + 60, where=self.OTHER)
        self.assertEqual(self.check([fake], mark=False, arx=(self.SET,)), 0)      # un directorio que no es de Arx
        self.assertEqual(self.recorded, [])

    def test_one_from_another_set_of_arx_counts(self):
        self.assertEqual(self.check([self.anchor(8, "x", where=self.OTHER)], mark=False), 1)
        self.assertEqual([e["kind"] for e in self.recorded][:1], ["self_stopped"])

    def test_several_that_disagree_are_all_said(self):
        head = self.line(7, boot="b1")
        older = self.anchor(5, "cabeza recortada", at=time.time() - 60)
        self.assertEqual(self.check([self.anchor(7, head), older], mark=False), 1)
        self.assertEqual([e["kind"] for e in self.recorded], ["self_stopped", "self_tamper"])
        self.assertEqual(sorted(a["seq"] for a in self.asked if a.get("op") == "stop_anchor_seen"), [5, 7])

    def test_the_newest_is_the_stop_that_is_said(self):
        head = "la misma parada, anclada dos veces"
        got = []
        with mock.patch.object(service, "_when", lambda at: got.append(at) or "t"):
            self.check([self.anchor(7, head, at=2_000_000_000.0), self.anchor(7, head, at=1_000_000_000.0)],
                       mark=False)
        self.assertEqual(got[0], 2_000_000_000.0)

    def test_a_map_that_cannot_be_read_is_not_an_empty_one(self):
        import errno
        from arx.modules import bpflsm

        def denied(path, flags=0):
            raise OSError(errno.EPERM, "no")
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [self.SET]), \
                mock.patch.object(bpflsm, "obj_get", denied):
            self.assertIsNone(bpflsm.anchor_entries())

        def missing(path, flags=0):
            raise OSError(errno.ENOENT, "no")
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [self.SET]), \
                mock.patch.object(bpflsm, "obj_get", missing):
            self.assertEqual(bpflsm.anchor_entries(), [])


class WhatFstabSaidAtStart(t._Clean):
    """Lo de dentro de los directorios de Arx que se acepta es lo que /etc/fstab declaraba al arrancar (como la raíz):
    sus líneas se recuerdan entonces y van con lo que el gate deja en /run."""

    def setUp(self):
        super().setUp()
        # las rutas de las pruebas, tal cual (en macOS /var es un enlace); la prueba de los enlaces usa el de verdad
        p = mock.patch.object(selfprotect, "_chase", os.path.normpath)
        p.start()
        self.addCleanup(p.stop)
        old = dict(config._places)
        self.addCleanup(config._places.update, old)

    def fstab(self, rows):
        path = os.path.join(self.d, "fstab")
        with open(path, "w") as f:
            f.write("\n".join(rows) + "\n")
        return mock.patch.object(selfprotect, "FSTAB", path)

    def declared(self, row, m, rows=(), table=None):
        with self.fstab([*rows, row]):
            config._places["inner"] = selfprotect.fstab_inside(["/var/lib/arx"])
        return selfprotect.fstab_declared(m, table)

    def test_the_lines_inside_are_remembered(self):
        with self.fstab(["/dev/sdb1 /var/lib/arx/vault ext4 defaults 0 2", "UUID=1 /var/lib/arx ext4 defaults 0 2",
                         "/dev/sdc1 /srv ext4 defaults 0 2", "/dev/sdd1 /var/lib/arx/x swap sw 0 0",
                         "/dev/sde1 /var/lib/arx/y ext4 noauto 0 0"]):
            got = selfprotect.fstab_inside(["/var/lib/arx"])
        self.assertEqual(got, [{"point": "/var/lib/arx/vault", "spec": "/dev/sdb1", "type": "ext4",
                                "opts": "defaults"}])

    def test_the_root_of_the_mount_is_the_filesystems_own(self):
        """Otro directorio del mismo disco montado ahí no es lo que declara la línea."""
        row = "/dev/sdb1 /var/lib/arx/q ext4 defaults,nofail 0 2"
        m = {"point": "/var/lib/arx/q", "source": "/dev/sdb1", "fstype": "ext4", "root": "/"}
        with mock.patch.object(selfprotect.os.path, "realpath", lambda p, *a, **k: p):
            self.assertTrue(self.declared(row, m))
            self.assertFalse(self.declared(row, dict(m, root="/mio")))

    def test_btrfs_its_subvolume(self):
        m = {"point": "/var/lib/arx/q", "source": "/dev/sdb1", "fstype": "btrfs", "root": "/@arx",
             "super": "rw,ssd,subvolid=257,subvol=/@arx"}
        with mock.patch.object(selfprotect.os.path, "realpath", lambda p, *a, **k: p):
            self.assertTrue(self.declared("/dev/sdb1 /var/lib/arx/q btrfs subvol=@arx 0 0", m))
            self.assertTrue(self.declared("/dev/sdb1 /var/lib/arx/q btrfs subvolid=257 0 0", m))
            self.assertFalse(self.declared("/dev/sdb1 /var/lib/arx/q btrfs subvol=@otro 0 0", m))
            # un directorio dentro del subvolumen, no su raíz
            self.assertFalse(self.declared("/dev/sdb1 /var/lib/arx/q btrfs subvol=@arx 0 0",
                                           dict(m, root="/@arx/dentro")))
            # sin subvol=: el de por defecto del sistema de ficheros
            with mock.patch.object(selfprotect, "_btrfs_default_id", lambda mount: 257):
                self.assertTrue(self.declared("/dev/sdb1 /var/lib/arx/q btrfs defaults 0 0", m))
            with mock.patch.object(selfprotect, "_btrfs_default_id", lambda mount: 300):
                self.assertFalse(self.declared("/dev/sdb1 /var/lib/arx/q btrfs defaults 0 0", m))
            with mock.patch.object(selfprotect, "_btrfs_default_id", lambda mount: None):
                self.assertFalse(self.declared("/dev/sdb1 /var/lib/arx/q btrfs defaults 0 0", m))

    def test_a_bind_is_the_directory_it_names(self):
        root_fs = {"id": 20, "point": "/", "source": "/dev/sda1", "fstype": "ext4", "root": "/", "dev": 0x801}
        srv = {"id": 30, "point": "/srv", "source": "/dev/sdc1", "fstype": "ext4", "root": "/", "dev": 0x821}
        m = {"id": 40, "point": "/var/lib/arx/q", "source": "/dev/sda1", "fstype": "ext4", "root": "/data/q",
             "dev": 0x801}
        row = "/data/q /var/lib/arx/q none bind 0 0"
        with mock.patch.object(config, "top_mount", lambda path, table=None, host=False:
                               srv if str(path).startswith("/srv") else root_fs), \
                mock.patch.object(selfprotect.os.path, "realpath", lambda p, *a, **k: p):
            self.assertTrue(self.declared(row, m, table=[root_fs, srv, m]))
            self.assertFalse(self.declared(row, dict(m, root="/data/otro"), table=[root_fs, srv, m]))
            self.assertFalse(self.declared(row, dict(m, dev=0x999), table=[root_fs, srv, m]))
            # el origen en un disco que su línea declara: ese disco, con su raíz
            rows = ["/dev/sdc1 /srv ext4 defaults 0 2"]
            bind = {"id": 41, "point": "/var/lib/arx/q", "source": "/dev/sdc1", "fstype": "ext4", "root": "/q",
                    "dev": 0x821}
            self.assertTrue(self.declared("/srv/q /var/lib/arx/q none bind 0 0", bind, rows, [root_fs, srv, bind]))
            self.assertFalse(self.declared("/srv/q /var/lib/arx/q none bind 0 0", dict(bind, root="/otro"), rows,
                                           [root_fs, srv, bind]))
            # y si lo que hay en /srv no es lo que su línea declaraba, tampoco
            srv["source"] = "/dev/sdz9"
            self.assertFalse(self.declared("/srv/q /var/lib/arx/q none bind 0 0", bind, rows, [root_fs, srv, bind]))

    def test_an_automount_and_what_it_mounts(self):
        row = "/dev/sdb1 /var/lib/arx/q ext4 noauto,x-systemd.automount 0 2"
        auto = {"id": 50, "point": "/var/lib/arx/q", "source": "systemd-1", "fstype": "autofs", "root": "/",
                "super": "rw,fd=56,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=7777"}
        real = {"id": 51, "point": "/var/lib/arx/q", "source": "/dev/sdb1", "fstype": "ext4", "root": "/"}
        selfprotect._AUTOFS_SEEN.clear()
        with mock.patch.object(selfprotect.os, "listdir", lambda p: ["3", "4"] if p == "/proc/1/fd" else []), \
                mock.patch.object(selfprotect.os, "readlink", lambda p: "pipe:[7777]" if p == "/proc/1/fd/4" else "x"), \
                mock.patch.object(selfprotect.os.path, "realpath", lambda p, *a, **k: p):
            self.assertTrue(self.declared(row, auto))                  # el autofs de systemd (su tubería, de PID 1)
            self.assertTrue(self.declared(row, real))                  # lo que monta al primer acceso
        selfprotect._AUTOFS_SEEN.clear()
        with mock.patch.object(selfprotect.os, "listdir", lambda p: ["3"] if p == "/proc/1/fd" else []), \
                mock.patch.object(selfprotect.os, "readlink", lambda p: "pipe:[1]"):
            self.assertFalse(self.declared(row, auto))                 # un autofs cuya tubería no es de PID 1
        self.assertFalse(self.declared("/dev/sdb1 /var/lib/arx/q ext4 defaults 0 2", auto))   # sin automount
        self.assertFalse(self.declared(row, dict(auto, source="otro")))
        # noauto sin automount: no lo monta el arranque
        with self.fstab(["/dev/sdb1 /var/lib/arx/q ext4 noauto 0 2"]):
            self.assertEqual(selfprotect.fstab_inside(["/var/lib/arx"]), [])

    def test_a_point_written_through_a_link_is_the_one_the_kernel_gives(self):
        real, link = os.path.join(self.d, "disco", "arx"), os.path.join(self.d, "varlib")
        os.makedirs(os.path.join(real, "q"))
        os.symlink(real, link)
        with self.fstab([f"/dev/sdb1 {link}/q ext4 defaults 0 2"]), \
                mock.patch.object(selfprotect, "_chase", lambda p: os.path.realpath(os.path.normpath(p))):
            got = selfprotect.fstab_inside([os.path.realpath(link)])
        self.assertEqual([e["point"] for e in got], [os.path.join(os.path.realpath(link), "q")])

    def test_quotes_in_a_tag(self):
        m = {"point": "/var/lib/arx/q", "source": "/dev/sdb1", "fstype": "ext4", "root": "/"}
        with mock.patch.object(selfprotect.os.path, "realpath",
                               lambda p, *a, **k: "/dev/sdb1" if p.endswith("by-uuid/ab-1") or p == "/dev/sdb1" else p):
            self.assertTrue(self.declared("UUID=ab-1 /var/lib/arx/q ext4 defaults 0 2", m))
            self.assertTrue(self.declared('UUID="ab-1" /var/lib/arx/q ext4 defaults 0 2', m))
            self.assertTrue(self.declared("UUID='ab-1' /var/lib/arx/q ext4 defaults 0 2", m))
            self.assertFalse(self.declared('UUID="ab-2" /var/lib/arx/q ext4 defaults 0 2', m))

    def test_only_what_was_remembered_counts(self):
        m = {"point": "/var/lib/arx/vault", "source": "/dev/sdb1", "fstype": "ext4"}
        old = config._places.get("inner")
        self.addCleanup(config._places.__setitem__, "inner", old)
        config._places["inner"] = []
        with mock.patch.object(selfprotect, "fstab_matches", lambda entry, mount, *a, **k: True):
            self.assertFalse(selfprotect.fstab_declared(m))
            config._places["inner"] = [{"point": "/var/lib/arx/vault", "spec": "/dev/sdb1", "type": "ext4"}]
            self.assertTrue(selfprotect.fstab_declared(m))

    def test_they_travel_with_the_places_in_run(self):
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(self.d, "run")})
        p.start()
        self.addCleanup(p.stop)
        old = dict(config._places)
        self.addCleanup(config._places.update, old)
        config.remember_places({"/var/lib/arx": {"dev": 1, "fsid": 2}}, [], [],
                               [{"point": "/var/lib/arx/vault", "spec": "/dev/sdb1", "type": "ext4"}])
        self.assertEqual(config.places_inner(), [{"point": "/var/lib/arx/vault", "spec": "/dev/sdb1",
                                                  "type": "ext4"}])
        with mock.patch.object(config, "_root_id", lambda: {"dev": 1}):
            self.assertTrue(config.publish_places(0))
            doc = config.published_doc(0)
        self.assertEqual(doc["inner"], config.places_inner())


class TheRecordOfThisBootInRun(t._Clean):
    """Lo declarado es lo del arranque: lo que el gate deja en /run lo ancla en el núcleo (ANCHOR_PLACES); el gate que
    vuelve en este arranque y no lo encuentra, o no es eso, no lo rehace con lo de ahora y lo dice."""

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(self.d, "run")})
        p.start()
        self.addCleanup(p.stop)
        old = dict(config._places)
        self.addCleanup(config._places.update, old)
        p = mock.patch.object(config, "_root_id", lambda: {"dev": 1})
        p.start()
        self.addCleanup(p.stop)

    def publish(self, inner=None):
        config.remember_places({"/var/lib/arx": {"dev": 1, "fsid": 2}}, [], [],
                               inner if inner is not None else
                               [{"point": "/var/lib/arx/vault", "spec": "/dev/sdb1", "type": "ext4"}])
        self.assertTrue(config.publish_places(0))
        return config.places_written()

    def verdict(self, anchors):
        with mock.patch.object(selfprotect, "places_anchors", lambda soft: anchors):
            return selfprotect.places_verdict(config.published_doc(0), 0)

    def test_the_same_as_anchored_is_taken(self):
        digest = self.publish()
        self.assertIsNone(self.verdict([digest]))
        self.assertIsNone(self.verdict([]))                         # el primer gate de este arranque

    def test_removed_or_changed_is_said(self):
        digest = self.publish()
        os.unlink(os.path.join(self.d, "run", config.PLACES_FILE))
        self.assertEqual(self.verdict([digest]), "gone")
        self.publish([{"point": "/var/lib/arx/otro", "spec": "/dev/sdz9", "type": "ext4"}])
        self.assertEqual(self.verdict([digest]), "changed")

    def test_one_of_a_previous_arx_is_informative_and_one_of_this_schema_without_its_lines_is_not(self):
        path = os.path.join(self.d, "run", config.PLACES_FILE)
        self.publish()
        doc = json.load(open(path))
        doc.pop("inner")
        doc.pop("schema")
        with open(path, "w") as f:
            json.dump(doc, f)
        os.chmod(path, 0o600)
        self.assertEqual(self.verdict([]), "old")
        doc["schema"] = config.PLACES_SCHEMA
        with open(path, "w") as f:
            json.dump(doc, f)
        self.assertEqual(self.verdict([]), "changed")
        f = selfprotect.findings([{"at": 1.0, "action": "self_places_record", "why": "old"}])
        self.assertEqual((f[0]["sev"], f[0]["why"]), ("info", "se completa al reiniciar el equipo"))
        f = selfprotect.findings([{"at": 1.0, "action": "self_places_record", "why": "gone"}])
        self.assertEqual(f[0]["sev"], "high")

    def test_the_gate_that_comes_back_does_not_take_what_fstab_says_now(self):
        digest = self.publish()
        os.unlink(os.path.join(self.d, "run", config.PLACES_FILE))
        fstab = os.path.join(self.d, "fstab")
        with open(fstab, "w") as f:
            f.write("/dev/sdz9 /var/lib/arx/nuevo ext4 defaults 0 2\n")
        with mock.patch.object(selfprotect, "places_anchors", lambda soft: [digest]), \
                mock.patch.object(selfprotect, "FSTAB", fstab), \
                mock.patch.object(selfprotect, "valid_mark", lambda: False), \
                mock.patch.object(selfprotect, "active_mounts", lambda paths: []), \
                mock.patch.object(config, "place_paths", lambda: ["/var/lib/arx"]), \
                mock.patch.object(selfprotect, "_chase", os.path.normpath), \
                mock.patch.object(sdbus, "manager_property", lambda name, path=None: 0):
            selfprotect.gate_places()
        self.assertEqual(config.places_inner(), [])
        self.assertEqual(config.places_expected(), [])
        self.assertEqual(selfprotect._places_said.get("why"), "gone")

    def test_a_doc_with_its_lines_keeps_them_whatever_fstab_says_now(self):
        """n09: el documento lleva sus líneas; las de ahora no las sustituyen."""
        fstab = os.path.join(self.d, "fstab")
        with open(fstab, "w") as f:
            f.write("/dev/sdz9 /var/lib/arx/nuevo ext4 defaults 0 2\n")
        doc = {"places": {"/var/lib/arx": {"dev": 1, "fsid": 2}}, "mounts": [], "expected": [],
               "inner": [{"point": "/var/lib/arx/vault", "spec": "/dev/sdb1", "type": "ext4"}]}
        with mock.patch.object(selfprotect, "FSTAB", fstab), \
                mock.patch.object(config, "place_paths", lambda: ["/var/lib/arx"]):
            selfprotect._remember_doc(doc)
        self.assertEqual([e["point"] for e in config.places_inner()], ["/var/lib/arx/vault"])

    def test_the_gate_anchors_before_writing_and_keeps_the_last_two(self):
        from arx.modules import bpflsm
        k = selfprotect.Keeper({})
        put = {}

        class Sec:
            def anchors(self):
                return {key: v for key, v in put.items()}

            def anchor_put(self, kind, aux, aid, at, digest, only=False):
                put[(kind, aux, aid)] = (at, digest)
                return True

            def anchor_drop(self, kind, aux, aid):
                put.pop((kind, aux, aid), None)
        k.sec = Sec()
        put[(bpflsm.ANCHOR_PLACES, 9, 0)] = (1.0, b"de otro soft-reboot")
        with mock.patch.object(selfprotect, "_soft_count", lambda: 0):
            k._anchor_places(b"a" * 32)
            k._anchor_places(b"b" * 32)
            k._anchor_places(b"b" * 32)                               # la misma: nada
            k._anchor_places(b"c" * 32)
        self.assertEqual(sorted(v[1] for key, v in put.items() if key[0] == bpflsm.ANCHOR_PLACES),
                         [b"b" * 32, b"c" * 32])
        self.assertNotIn((bpflsm.ANCHOR_PLACES, 9, 0), put)


class TheWitnessScannerThread(unittest.TestCase):
    """El hilo de la red del testigo: en cada vuelta, los apagados sin arranque y la vista desde fuera; un fallo en
    una no deja sin la otra."""

    def test_each_round_does_both(self):
        import threading
        from arx.modules import witness_server as ws
        stop, calls = threading.Event(), []

        class W:
            def check_shutdowns(self):
                calls.append("apagados")
                raise RuntimeError("una vuelta rota")

            def scan_round(self):
                calls.append("fuera")
                if calls.count("fuera") == 2:
                    stop.set()
        ws.scanner_loop(W(), stop, every=0)
        self.assertEqual(calls, ["apagados", "fuera", "apagados", "fuera"])


class LookingWithoutReadingUnderHeld(t._Clean):
    """En un directorio de Arx retenido no se lee; abrirlo con O_PATH (para saber qué montaje es, sin leer nada) sí se
    puede."""

    def test_an_o_path_open_is_not_a_read(self):
        root = os.path.realpath(os.path.join(self.d, "estado"))
        os.makedirs(root)
        self.addCleanup(config._rest_guard.update, roots=())
        self.addCleanup(config._places.update, held=[])
        config.enforce_rest([root])
        config._places["held"] = [root]
        config.disk_rest(True)
        o_path = 0o10000000
        with mock.patch.object(config.os, "O_PATH", o_path, create=True):
            config._rest_audit("open", (root, None, o_path | os.O_CLOEXEC))          # no lanza
            with self.assertRaises(OSError) as cm:
                config._rest_audit("open", (os.path.join(root, "mode.json"), "r", os.O_RDONLY))
        self.assertEqual(cm.exception.errno, errno.EACCES)


class TheConfigurationOnceTheDirectoriesAreJudged(t._Clean):
    """Lo que un servicio lee al arrancar, ya juzgados sus directorios: con el de configuración retenido, la última
    configuración leída de él; lo que se compara al arrancar, «no legible» y no «no está»."""

    def setUp(self):
        super().setUp()
        self.c = os.path.realpath(os.path.join(self.d, "c"))
        os.makedirs(self.c)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": self.c})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(config._places.update, held=[])
        self.addCleanup(config._config_kept.update, v=None)
        config._config_kept.update(v=None)
        config.write_json(config.config_path(), {"protect": {"enabled": True}})

    def test_with_its_loader_and_the_last_one_read_when_held(self):
        self.assertEqual(config.config_after_places(), {"protect": {"enabled": True}})
        with open(config.config_path(), "w") as f:
            f.write('{"protect": {"enabled": false}}')            # lo de encima
        config._places["held"] = [self.c]
        self.assertEqual(config.config_after_places(lambda: self.fail("no se lee")), {"protect": {"enabled": True}})
        config._places["held"] = []
        self.assertEqual(config.config_after_places(lambda: {"mode": "x"}), {"mode": "x"})

    def test_held_and_nothing_read_before_the_loader_decides(self):
        config._places["held"] = [self.c]

        def loader():
            config.read_after_places(config.config_path())
        with mock.patch.object(config, "_config_kept", {"v": None}):
            self.assertEqual(config.config_after_places(loader, fallback={"f": 1}), {"f": 1})

    def test_a_configuration_that_cannot_be_read_keeps_the_last_one(self):
        def broken():
            raise OSError(errno.EIO, "io")
        with mock.patch.object(config, "_config_kept", {"v": None}):
            self.assertEqual(config.config_after_places(broken, fallback={"f": 1}), {"f": 1})
            config.config_after_places()
            self.assertEqual(config.config_after_places(broken, fallback={"f": 1}), {"protect": {"enabled": True}})

    def test_what_is_compared_at_start_is_unreadable_not_missing(self):
        path = os.path.join(self.c, "estado.json")
        config.write_json(path, {"a": 1})
        self.assertEqual(config.read_after_places(path, {}), {"a": 1})
        config._places["held"] = [self.c]
        with self.assertRaises(config.HeldUnreadable) as cm:
            config.read_after_places(path, {})
        self.assertEqual(cm.exception.errno, errno.EACCES)
        self.assertTrue(config.held_path(path))
        self.assertFalse(config.held_path(os.path.join(self.d, "otro")))


class TheWitnessAndAShutdownWithoutTheStartAfter(unittest.TestCase):
    """El testigo: tras un «shutdown» sin el arranque siguiente, a los 10 min, si el servidor contesta todavía, crítico
    una vez; si no contesta, se está reiniciando y lo dirá el silencio."""

    def setUp(self):
        import test_030_witness as tw
        saved = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR", "ARX_WITNESS_DIR")}

        def restore():
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)
        case = tw.Base("run")
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.case = case
        self.aid = case.pair()
        self.w = case.w
        a = self.w.agents[self.aid]
        a["addr"] = "192.0.2.10"
        a["ports"] = {"tcp": [22, 443], "addrs": ["192.0.2.10"]}

    def shutdown(self):
        from arx.modules import witness
        witness.beat_once()
        witness.final("shutdown")
        a = self.w.agents[self.aid]
        a["addr"] = "192.0.2.10"
        a["ports"] = {"tcp": [22, 443], "addrs": ["192.0.2.10"]}
        self.assertEqual(a["status"], "stopped")

    def test_the_server_still_answers(self):
        from arx.modules import witness_server as ws
        self.shutdown()
        probed = []

        def probe(host, ports):
            probed.append((host, list(ports)))
            return {22}
        self.case.clock.t += ws.SHUTDOWN_UP_S - 30
        self.assertEqual(self.w.check_shutdowns(probe), 0)
        self.assertEqual(probed, [])                                  # aún no
        self.case.clock.t += 60
        self.assertEqual(self.w.check_shutdowns(probe), 1)
        self.assertEqual(probed, [("192.0.2.10", [22, 443])])
        self.assertIn("no ocurrió", self.case.texts())
        self.assertEqual(self.w.check_shutdowns(probe), 0)            # una vez
        self.case.clock.t += ws.REBOOT_GRACE_S
        self.assertEqual(self.w.check_silence(), 0)                   # ya dicho: el silencio no lo repite enseguida

    def test_a_server_that_does_not_answer_is_rebooting(self):
        from arx.modules import witness_server as ws
        self.shutdown()
        self.case.clock.t += ws.SHUTDOWN_UP_S + 1
        self.assertEqual(self.w.check_shutdowns(lambda host, ports: set()), 0)
        self.case.clock.t += ws.REBOOT_GRACE_S
        self.assertEqual(self.w.check_silence(), 1)                   # no volvió del reinicio

    def test_back_with_its_start_nothing_is_probed(self):
        from arx.modules import witness, witness_server as ws
        self.shutdown()
        witness.beat_once()                                           # «started» otra vez
        self.case.clock.t += ws.SHUTDOWN_UP_S + 1
        self.assertEqual(self.w.check_shutdowns(lambda host, ports: self.fail("no se prueba")), 0)

    def test_behind_nat_it_is_not_probed(self):
        from arx.modules import witness_server as ws
        self.shutdown()
        self.w.agents[self.aid]["ports"] = {"tcp": [22], "addrs": ["10.0.0.5"]}
        self.case.clock.t += ws.SHUTDOWN_UP_S + 1
        self.assertEqual(self.w.check_shutdowns(lambda host, ports: self.fail("no se prueba")), 0)


if __name__ == "__main__":
    unittest.main()

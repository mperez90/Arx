"""Los avisos de escritura por identificador: de dónde sale la ruta, y que nadie se queda sin desmontar por ellos."""
import ctypes
import errno
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx.modules import fidpaths, ransomware  # noqa: E402

NOBODY = 4194999
CLOSE_WRITE = ransomware.FAN_CLOSE_WRITE


def record(kind, fsid, handle, name=b""):
    body = fsid + struct.pack("=Ii", len(handle), 1) + handle + name
    body += b"\0" * (-len(body) % 4)
    return struct.pack("=BBH", kind, 0, 4 + len(body)) + body


def notice(mask, pid, *records):
    info = b"".join(records)
    size = ransomware._EVENT.size
    return ransomware._EVENT.pack(size + len(info), ransomware.FANOTIFY_METADATA_VERSION, 0, size, mask, -1, pid) + info


def parse(data):
    return fidpaths.parse(data, ransomware._EVENT, ransomware.FANOTIFY_METADATA_VERSION)


class TheNotice(unittest.TestCase):
    FS = b"12345678"

    def test_it_names_the_file_its_folder_and_the_name_it_had(self):
        data = (notice(CLOSE_WRITE, 7, record(2, self.FS, b"folder!!", b"hola\0"), record(1, self.FS, b"thefile!"))
                + notice(CLOSE_WRITE, 8, record(1, self.FS, b"another!")))
        one, two = parse(data)
        self.assertEqual((one.pid, one.name), (7, b"hola"))
        self.assertTrue(one.file.startswith(self.FS) and one.file.endswith(b"thefile!"))
        self.assertTrue(one.dir.endswith(b"folder!!"))
        self.assertEqual((two.pid, two.dir, two.name), (8, None, None))

    def test_an_overflow_has_nobody(self):
        (only,) = parse(notice(ransomware.FAN_Q_OVERFLOW, 0))
        self.assertEqual((only.mask, only.file, only.dir), (ransomware.FAN_Q_OVERFLOW, None, None))

    def test_a_cut_notice_is_not_read_past_its_end(self):
        whole = notice(CLOSE_WRITE, 7, record(1, self.FS, b"thefile!"))
        for cut in range(len(whole)):
            self.assertEqual(parse(whole[:cut]), [])
        long = bytearray(whole)
        struct.pack_into("=I", long, ransomware._EVENT.size + 12, 4096)   # un manejador que dice ser mayor que su registro
        self.assertIsNone(parse(bytes(long))[0].file)


class ThePlace(unittest.TestCase):
    """Un volumen montado en varios sitios: vale la ruta de lo que se vigila."""

    def setUp(self):
        self.table = [{"dev": 5, "root": "/", "point": "/"}, {"dev": 5, "root": "/var/x", "point": "/srv/datos"},
                      {"dev": 9, "root": "/", "point": "/otro"}]
        for p in (mock.patch.object(fidpaths.config, "mount_table", lambda: self.table),):
            p.start()
            self.addCleanup(p.stop)
        self.places = fidpaths.Places(lambda p: 2 if p.startswith("/srv") else 0)
        self.places._table = self.table

    def volume(self, mount, root="/", dev=5):
        vol = fidpaths._Volume.__new__(fidpaths._Volume)
        vol.mount, vol.root, vol.dev, vol.fsids = mount, root, dev, {b"x" * 8}
        return vol

    def name(self, vol, seen, st=None):
        with self.places.batch():
            return next(iter(self.places._names(vol, seen, st or types.SimpleNamespace(st_nlink=1, st_dev=1, st_ino=2))), "")

    def test_a_folder_mounted_elsewhere_is_told_by_the_watched_one(self):
        self.assertEqual(self.name(self.volume("/"), "/var/x/sub/f"), "/srv/datos/sub/f")
        self.assertEqual(self.name(self.volume("/"), "/var/x"), "/srv/datos")
        self.assertEqual(self.name(self.volume("/"), "/var/xy/f"), "/var/xy/f")
        self.assertEqual(self.name(self.volume("/otro", dev=9), "/f"), "/otro/f")

    def test_a_new_mount_is_seen_at_the_next_batch(self):
        self.assertEqual(self.name(self.volume("/"), "/var/y/f"), "/var/y/f")
        self.table = [*self.table, {"dev": 5, "root": "/var/y", "point": "/srv/mas"}]
        self.assertEqual(self.name(self.volume("/"), "/var/y/f"), "/srv/mas/f")

    def part(self, found):
        """Un disco del que solo está montada una parte; `found`: si por ella se llega al fichero."""
        self.table = [{"dev": 5, "root": "/parte", "point": "/srv/datos"}]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f")
            with open(path, "w", newline="\n") as f:
                f.write("x")
            st = os.stat(path)
            if not found:
                os.unlink(path)
            self.places._door = lambda mount: fd
            fd = os.open(d, os.O_RDONLY)
            try:
                return self.name(self.volume("/srv/datos", "/parte"), "/f", st)
            finally:
                os.close(fd)

    def test_with_part_of_the_disk_mounted_its_files_are_there(self):
        self.assertEqual(self.part(True), "/srv/datos/f")

    def test_a_deleted_one_of_another_mounted_part_is_told_by_that_part(self):
        self.table = [{"dev": 5, "root": "/parte", "point": "/srv/datos"}, {"dev": 5, "root": "/otra", "point": "/srv/otra"}]
        gone = types.SimpleNamespace(st_nlink=0, st_dev=1, st_ino=2)
        vol = self.volume("/srv/datos", "/parte")
        self.assertEqual(self.name(vol, "/otra/f", gone), "/srv/otra/f")
        self.assertEqual(self.name(vol, "/f", gone), "/srv/datos/f")

    def direct(self, mount, root, seen, **more):
        """Sin copia del montaje: la puerta es él mismo, y la ruta ya viene entera."""
        vol = self.volume(mount, root)
        with self.places.batch():
            self.places._open[mount] = -1
            self.places._direct.add(mount)
            return self.places._names(vol, seen, types.SimpleNamespace(st_nlink=1, st_dev=1, st_ino=2))[0]

    def test_by_the_mount_itself_the_path_comes_whole(self):
        self.table = [{"dev": 5, "root": "/", "point": "/disco"}, {"dev": 5, "root": "/x", "point": "/srv/datos"}]
        self.assertEqual(self.direct("/disco", "/", "/disco/f"), "/disco/f")
        self.assertEqual(self.direct("/disco", "/", "/disco/x/f"), "/srv/datos/f")
        self.assertEqual(self.direct("/srv/datos", "/x", "/srv/datos/f"), "/srv/datos/f")
        self.assertEqual(self.direct("/srv/datos", "/x", "/fuera/f"), "/disco/fuera/f")

    def test_other_mounts_only_when_none_that_matters_has_it(self):
        self.places = fidpaths.Places(lambda p: 2 if p.startswith("/srv") else 0, lambda: ["/srv/datos/hoy"])
        self.table = [{"dev": 5, "root": "/a", "point": "/capa/1"}, {"dev": 5, "root": "/a", "point": "/srv/datos"},
                      {"dev": 5, "root": "/b", "point": "/capa/2"}]
        with self.places.batch():
            self.assertEqual(self.places._places_of(5), ([("/a", "/srv/datos")], [("/a", "/capa/1"), ("/b", "/capa/2")]))
        self.places.tops = lambda: ["/capa"]
        self.places.watch([])                        # al volver a marcar, las carpetas que importan pueden ser otras
        with self.places.batch():
            self.assertEqual(len(self.places._places_of(5)[0]), 2)

    def lib(self, *errs):
        """Un núcleo que a cada volumen, por orden, contesta con ese error (0: da el fichero)."""
        answers = list(errs)

        def by_handle(door, handle, flags):
            err = answers.pop(0)
            if not err:
                return os.open("/", os.O_RDONLY)
            ctypes.set_errno(err)
            return -1
        self.places._lib = types.SimpleNamespace(open_by_handle_at=by_handle)

    def test_gone_only_if_every_disk_says_so(self):
        self.places._volumes = [self.volume("/"), self.volume("/otro", dev=9)]
        key, doors = b"x" * 24, {}
        self.places._door = lambda mount: doors.get(mount, 3)
        for errs, gone in (((errno.ESTALE, errno.ESTALE), True), ((errno.ESTALE, errno.EPERM), False)):
            self.lib(*errs)
            self.assertIsNone(self.places.find(key))
            self.assertEqual(self.places.gone, gone)
        doors["/otro"] = -1                          # uno no se pudo abrir: no se sabe
        self.lib(errno.ESTALE)
        self.assertIsNone(self.places.find(key))
        self.assertFalse(self.places.gone)
        self.assertIsNone(self.places.find(None))
        self.assertFalse(self.places.gone)

    def test_of_two_with_the_same_identifier_the_one_that_matters_and_the_other_closed(self):
        self.places._volumes = [self.volume("/"), self.volume("/srv/copia", dev=9)]
        self.places._door = lambda mount: 3
        self.places._names = lambda vol, seen, st: [vol.mount, "/mas"]
        for order in (1, -1):
            self.places._volumes = self.places._volumes[::order]
            self.lib(0, 0)
            held = len(os.listdir("/dev/fd"))
            with mock.patch.object(fidpaths.os, "readlink", lambda p: "/f"):
                found = self.places.find(b"x" * 24)
            os.close(found.fd)
            self.assertEqual((found.path, found.also, len(os.listdir("/dev/fd"))), ("/srv/copia", ("/mas",), held))

    def test_every_path_of_a_file_with_the_one_that_matters_first(self):
        self.table = [{"dev": 5, "root": "/", "point": "/"}, {"dev": 5, "root": "/x", "point": "/otro"},
                      {"dev": 5, "root": "/x", "point": "/srv/x"}]
        self.places.tops = lambda: ["/srv", "/otro"]
        with self.places.batch():
            got = self.places._names(self.volume("/"), "/x/f", types.SimpleNamespace(st_nlink=1, st_dev=1, st_ino=2))
        self.assertEqual((got[0], sorted(got)), ("/srv/x/f", ["/otro/f", "/srv/x/f", "/x/f"]))

    def test_what_belongs_to_no_known_disk_is_not_told_as_gone(self):
        self.places._volumes = [self.volume("/")]
        self.places._door = lambda mount: 3
        self.lib(errno.ESTALE)
        self.assertIsNone(self.places.find(b"z" * 24))
        self.assertFalse(self.places.gone)

    def test_a_disk_unmounted_in_the_middle_is_not_told_as_gone(self):
        self.places._volumes = [self.volume("/")]
        self.places._door = lambda mount: 3
        with self.places.batch():
            self.table = list(self.table)
            self.lib(errno.ESTALE)
            self.assertIsNone(self.places.find(b"x" * 24))
            self.assertFalse(self.places.gone)

    def test_the_mount_it_was_seen_whole_from_goes_away(self):
        part, whole = {"dev": 5, "root": "/x", "point": "/srv/datos"}, {"dev": 5, "root": "/", "point": "/disco"}
        self.table = [part, whole]
        looked = []

        def at(path, **_k):
            return next((e for e in self.table if e["point"] == path), {"dev": 1, "root": "/", "point": "/"}), path
        with mock.patch.object(fidpaths.config, "mount_at", at), mock.patch.object(fidpaths, "_fsid", lambda *a: b"x" * 8):
            self.places.watch(["/srv/datos"])
            self.places._door = lambda mount: looked.append(mount) or -1
            self.places.find(b"x" * 24)
            self.table = [part]
            self.places.find(b"x" * 24)
            same = self.places._volumes
            self.places.find(b"x" * 24)
            self.assertIs(self.places._volumes, same)            # con los mismos montajes, nada se mira otra vez
        self.assertEqual(looked, ["/disco", "/srv/datos", "/srv/datos"])

    def test_a_disk_seen_whole_elsewhere_is_looked_at_from_there(self):
        table = [{"dev": 5, "root": "/x", "point": "/srv/datos"}, {"dev": 5, "root": "/", "point": "/tapado"},
                 {"dev": 5, "root": "/", "point": "/disco"}]
        at = {"/srv/datos": table[0], "/tapado": {"dev": 7, "root": "/", "point": "/tapado"}, "/disco": table[2]}
        with mock.patch.object(fidpaths.config, "mount_table", lambda: table), \
                mock.patch.object(fidpaths.config, "mount_at", lambda p, **k: (at.get(p), p)):
            vol = fidpaths._Volume("/srv/datos")
        self.assertEqual((vol.mount, vol.root, vol.dev), ("/disco", "/", 5))

    def test_what_is_not_mounted_anywhere_has_no_place(self):
        self.assertEqual(self.part(False), "")


class Lib:
    """Un núcleo de mentira: qué marcas le pidieron, y a cuáles dice que no."""

    def __init__(self, refuse=None):
        self.asked, self.refuse = [], refuse or {}

    def fanotify_mark(self, fd, flags, mask, _at, path):
        self.asked.append((fd, flags, mask, os.fsdecode(path)))
        err = self.refuse.get((fd, os.fsdecode(path)))
        if err:
            ctypes.set_errno(err)
            return -1
        return 0


class TheMarks(unittest.TestCase):
    def setUp(self):
        self.w = ransomware.Watch(["/srv"])
        self.w.fd, self.w.wr_fd, self.w.del_fd = 7, 8, -1
        for p in (mock.patch.object(ransomware, "watch_mounts", lambda roots: ["/srv", "/"]),
                  mock.patch.object(self.w.places, "watch"), mock.patch.dict(ransomware._state), mock.patch.dict(ransomware._watch)):
            p.start()
            self.addCleanup(p.stop)
        self.on()

    def added(self, lib):
        return [(fd, path) for fd, flags, _mask, path in lib.asked if flags & ransomware.FAN_MARK_ADD]

    def test_writes_go_to_the_group_that_holds_nothing(self):
        lib = Lib()
        self.w.mark(lib)
        self.assertEqual(self.added(lib), [(8, "/srv"), (8, "/")])
        self.assertEqual((self.w._held, self.w._held_fid), ([], ["/srv", "/"]))
        self.assertEqual(ransomware._state["marks"], ["/srv", "/"])

    def test_a_disk_without_identifiers_keeps_its_descriptors(self):
        lib = Lib({(8, "/srv"): errno.ENODEV})
        self.w.mark(lib)
        self.assertEqual(self.added(lib), [(8, "/srv"), (8, "/"), (7, "/srv")])
        self.assertEqual((self.w._held, self.w._held_fid), ([("/srv", ransomware.FAN_MARK_FILESYSTEM)], ["/"]))
        self.assertFalse(ransomware._state["failed"])
        lib = Lib()                                  # y si luego sí los da, deja de contarse dos veces
        self.w.mark(lib)
        self.assertIn((7, ransomware.FAN_MARK_REMOVE | ransomware.FAN_MARK_FILESYSTEM, CLOSE_WRITE, "/srv"), lib.asked)
        self.assertEqual(self.w._held, [])

    def test_a_btrfs_subvolume_is_marked_by_the_top_of_its_volume(self):
        lib, top = Lib({(8, "/srv"): errno.EXDEV}), os.open("/", os.O_RDONLY)
        with mock.patch.object(fidpaths, "_btrfs_top", lambda _lib, mount: top), mock.patch.object(fidpaths, "libc", lambda: None):
            self.assertEqual(fidpaths.mark(lib, 8, ransomware.FAN_MARK_FILESYSTEM, CLOSE_WRITE, "/srv"), 0)
        self.assertEqual(lib.asked[-1][3], f"/proc/self/fd/{top}")
        with self.assertRaises(OSError):
            os.fstat(top)                            # y no se queda abierta

    def on(self, **volumes):
        """Cada montaje, en su volumen."""
        p = mock.patch.object(fidpaths, "volume", lambda m: volumes.get(m.strip("/") or "raiz"))
        p.start()
        self.addCleanup(p.stop)

    def test_a_volume_already_marked_is_not_also_listened_to_with_descriptors(self):
        self.on(srv=5, raiz=5)
        lib = Lib({(8, "/srv"): errno.EXDEV})
        with mock.patch.object(fidpaths, "_btrfs_top", side_effect=OSError(errno.ESTALE, "x")):
            self.w.mark(lib)
        self.assertEqual(self.added(lib), [(8, "/srv"), (8, "/")])
        self.assertEqual((self.w._held, sorted(ransomware._state["marks"])), ([], ["/", "/srv"]))
        self.assertFalse(ransomware._state["failed"])

    def temp(self, lib, want=True):
        """Los temporales, cada uno en su disco; `/var/tmp`, otro subvolumen del de los datos."""
        with mock.patch.object(ransomware.collect, "wants_temp", lambda: want), \
                mock.patch.object(ransomware.os.path, "ismount", lambda p: True), \
                mock.patch.object(ransomware.os, "stat", lambda p, **k: types.SimpleNamespace(st_dev=p)):
            self.w.mark_temp(lib)
        return [(fd, flags & (ransomware.FAN_MARK_ADD | ransomware.FAN_MARK_REMOVE), path) for fd, flags, _mask, path in lib.asked]

    def test_temporaries_are_marked_once_and_removed(self):
        self.on(**{"srv": 5, "raiz": 1, "tmp": 6, "var/tmp": 5, "dev/shm": 8})
        add, remove = ransomware.FAN_MARK_ADD, ransomware.FAN_MARK_REMOVE
        self.assertEqual(self.temp(Lib({(8, "/dev/shm"): errno.ENODEV})), [(8, add, "/tmp"), (8, add, "/dev/shm"), (7, add, "/dev/shm")])
        self.assertEqual(self.w._temps, ["/tmp"])
        self.assertIn("/tmp", self.w.places.watch.call_args[0][0])       # y sus avisos se saben situar
        self.assertEqual(self.temp(Lib(), want=False), [(fd, remove, m) for m in ("/tmp", "/dev/shm") for fd in (8, 7)])
        self.assertEqual(self.w._temps, [])

    def test_removing_one_from_a_btrfs_goes_by_the_top_too(self):
        lib, top = Lib({(8, "/srv"): errno.EXDEV}), os.open("/", os.O_RDONLY)
        with mock.patch.object(fidpaths, "_btrfs_top", lambda _lib, mount: top), mock.patch.object(fidpaths, "libc", lambda: None):
            self.assertEqual(fidpaths.unmark(lib, 8, ransomware.FAN_MARK_FILESYSTEM, CLOSE_WRITE, "/srv"), 0)
        self.assertEqual(lib.asked[-1], (8, ransomware.FAN_MARK_REMOVE | ransomware.FAN_MARK_FILESYSTEM, CLOSE_WRITE,
                                         f"/proc/self/fd/{top}"))

    def test_a_lost_mark_is_noticed(self):
        lib = Lib()
        with mock.patch.object(ransomware, "watch_mounts", lambda roots: ["/srv"]), \
                mock.patch.object(fidpaths.config, "mount_table", lambda info=None: [{"point": "/srv"}]):
            self.w._disks_moved(lib)
            self.w.mark(lib)
            self.assertFalse(self.w._disks_moved(lib))
            self.assertTrue(self.w._disks_moved(Lib({(8, "/srv"): errno.ENOENT})))


class TheWrites(unittest.TestCase):
    """De cada aviso, su ruta; y el juicio, cuando ya no hay nada abierto."""
    DIR, FILE = b"12345678" + b"d" * 16, b"12345678" + b"f" * 16
    folder = "/"

    def setUp(self):
        self.w = ransomware.Watch(["/srv"])
        self.w.places = self
        self.w._dir_paths.clear()
        self.found, self.inside, self.noted, self.gone = {}, False, [], False
        self.w.note = lambda pid, path, proc=None: self.noted.append((pid, path, self.inside))
        for p in (mock.patch.dict(ransomware._state), mock.patch.dict(ransomware._watch), mock.patch.object(ransomware, "wrote")):
            p.start()
            self.addCleanup(p.stop)

    # lo que hace `Places`
    def batch(self):
        outer = self

        class Batch:
            def __enter__(self):
                outer.inside = True

            def __exit__(self, *exc):
                outer.inside = False
        return Batch()

    def find(self, key):
        got = self.found.get(key)
        if got is None:
            return None
        path, nlink, size = got
        return fidpaths.Found(os.open(self.folder if key == self.DIR else "/", os.O_RDONLY), path, types.SimpleNamespace(st_nlink=nlink, st_size=size, st_uid=0, st_mode=0o755))

    def write(self, name=b"informe.txt", folder=True):
        event = fidpaths.Event(CLOSE_WRITE, NOBODY, self.FILE, self.DIR if folder else None, name)
        with mock.patch.object(fidpaths, "parse", lambda *a: [event]):
            self.w.handle_writes(b"x")

    def test_the_file_where_it_is_now(self):
        self.found = {self.FILE: ("/srv/nuevo.txt", 1, 3), self.DIR: ("/srv", 2, 0)}
        self.write()
        self.assertEqual(self.noted, [(NOBODY, "/srv/nuevo.txt", False)])

    def test_a_deleted_one_where_it_was(self):
        for gone in ({}, {self.FILE: ("/srv/informe.txt", 0, 3)}, {self.FILE: ("/", 0, 3)}):
            self.noted.clear()
            self.w._dir_paths.clear()
            self.found = {**gone, self.DIR: ("/srv/a", 2, 0)}
            self.write()
            self.assertEqual(self.noted, [(NOBODY, "/srv/a/informe.txt", False)], gone)

    def test_every_root_it_is_in_has_changed(self):
        find = self.find
        self.find = lambda key: (got := find(key)) and got._replace(also=("/srv/nginx/a.conf", "/otro/a.conf"))
        self.found = {self.FILE: ("/etc/nginx/a.conf", 1, 3)}
        with mock.patch.object(self.w, "_system_hit") as hit:
            self.write()
        hit.assert_called_once_with(NOBODY, "/etc/nginx/a.conf")
        self.assertIn(mock.call("/srv/nginx/a.conf", ["/srv"]), ransomware.wrote.mock_calls)

    def test_an_open_one_with_no_name_told_keeps_its_path(self):
        self.found = {self.FILE: ("/srv/informe.txt", 0, 3)}
        self.write(name=None, folder=False)
        self.assertEqual(self.noted, [(NOBODY, "/srv/informe.txt", False)])

    def test_of_several_paths_the_one_of_the_system_then_the_watched(self):
        ranks = [self.w._rank(p) for p in ("/etc/nginx/a.conf", "/srv/nginx/a.conf", "/otro/a.conf")]
        self.assertEqual(ranks, [2, 1, 0])

    def test_what_had_no_place_is_looked_for_again_after_marking(self):
        self.watch = lambda mounts: None
        self.w._inside.update({b"a": False, b"b": True, b"c": False, b"d": True})
        self.w._dir_paths.update({b"a": "", b"b": "/srv", b"c": "/mnt/nuevo/a", b"d": "/etc/nginx"})   # c: fuera, hasta ahora
        self.w._dir_owners.update(dict.fromkeys((b"a", b"b", b"c", b"d"), 0))
        self.w._locate([])
        self.assertEqual([list(d) for d in (self.w._inside, self.w._dir_paths, self.w._dir_owners)], [[b"b", b"d"]] * 3)

    def test_one_with_no_place_is_counted(self):
        ransomware._state["unplaced"] = 0
        self.write()
        self.write(name=None, folder=False)
        self.assertEqual((ransomware._state["unplaced"], self.noted), (2, []))

    def test_only_one_that_no_longer_exists_leaves_the_folders_as_quiet(self):
        for self.gone, since in ((True, 5.0), (False, None)):
            ransomware._watch.update(since=5.0)
            self.w._dir_paths.clear()
            self.write()
            self.assertEqual(ransomware._watch["since"], since)
        ransomware._watch.update(since=5.0)
        self.found = {self.FILE: ("", 1, 3)}         # existe, y no está en nada de lo montado
        self.write(name=None, folder=False)
        self.assertIsNone(ransomware._watch["since"])

    def test_of_a_file_with_two_names_the_one_that_was_written(self):
        with tempfile.TemporaryDirectory() as self.folder:
            one = os.path.join(self.folder, "informe.txt")
            with open(one, "w", newline="\n") as f:
                f.write("x")
            os.link(one, os.path.join(self.folder, "otro"))
            st = os.stat(one)
            held = len(os.listdir("/dev/fd"))

            def find(key):
                if key == self.DIR:
                    return fidpaths.Found(os.open(self.folder, os.O_RDONLY), "/srv/a", os.stat(self.folder))
                return fidpaths.Found(os.open(one, os.O_RDONLY), "/srv/b/otro", st)
            with mock.patch.object(self, "find", find):
                self.write()
                self.write(name=b"ya-no-esta")
            self.assertEqual([path for _pid, path, _in in self.noted], ["/srv/a/informe.txt", "/srv/b/otro"])
            self.assertEqual(len(os.listdir("/dev/fd")), held)

    def test_what_arx_itself_writes_is_not_judged(self):
        self.found = {self.FILE: ("/srv/mio", 1, 3)}
        event = fidpaths.Event(CLOSE_WRITE, os.getpid(), self.FILE, self.DIR, b"mio")
        with mock.patch.object(fidpaths, "parse", lambda *a: [event]), mock.patch.object(self.w, "_packed") as packed:
            self.w.handle_writes(b"x")
        self.assertEqual(self.noted, [])
        packed.assert_not_called()

    def test_deletes_are_placed_with_the_disks_open_and_judged_with_them_closed(self):
        placed, judged = [], []
        with mock.patch.object(self.w, "_outside", lambda key: (placed if self.inside else judged).append(key) or True):
            self.w._count_deletes(notice(ransomware.FAN_DELETE, NOBODY, record(2, b"12345678", b"d" * 16, b"x\0")), {}, {}, {})
        self.assertEqual(len(placed), 1)

    def test_a_big_one_is_looked_at_while_it_is_open(self):
        seen = []
        self.found = {self.FILE: ("/srv/todo.tar", 1, ransomware.collect.PACK_MIN)}
        with mock.patch.object(self.w, "_packed", lambda found, pid: seen.append((found.path, pid, self.inside))):
            self.write()
            self.found = {self.FILE: ("/srv/poco.tar", 1, ransomware.collect.PACK_MIN - 1)}
            self.write()
        self.assertEqual(seen, [("/srv/todo.tar", NOBODY, True)])

    def test_lost_notices_leave_nothing_as_quiet(self):
        ransomware._watch.update(since=5.0)
        ransomware._state["overflow"] = 0
        self.w.handle_writes(notice(ransomware.FAN_Q_OVERFLOW, 0))
        self.assertEqual((ransomware._state["overflow"], ransomware._watch["since"]), (1, None))

    def test_a_bait_opened_before_the_write_is_known_when_the_write_is_judged(self):
        order = []
        self.w.fd, self.w.wr_fd, self.w.del_fd = 7, 8, -1
        self.w._marked_at = self.w._canary_at = time.monotonic()
        with mock.patch.object(self.w, "mark_temp"), mock.patch.object(ransomware, "meet_engines"), \
                mock.patch.object(ransomware.os, "read", lambda fd, n: order.append(("leer", fd)) or b"escrituras"), \
                mock.patch.object(ransomware.fanfd, "read", lambda fd, events=0: order.append(("leer", fd)) or (b"", True)), \
                mock.patch.object(self.w, "handle_writes", lambda data: order.append(("juzgar", data))):
            self.w._round(None, types.SimpleNamespace(poll=lambda ms: [(8, 1)]))
        self.assertEqual(order, [("leer", 8), ("leer", 7), ("juzgar", b"escrituras")])


class TheLoop(unittest.TestCase):
    def test_the_three_groups_are_listened_to_and_closed_at_the_end(self):
        w, pairs, rounds = ransomware.Watch(["/srv"]), [os.pipe() for _ in range(3)], []
        for _r, other in pairs:
            self.addCleanup(os.close, other)
        w.fd, w.wr_fd, w.del_fd = (r for r, _other in pairs)

        def one_round(libc, poll):
            for _r, other in pairs:
                os.write(other, b"x")
            rounds.append(sorted(fd for fd, _ev in poll.poll(0)))
            ransomware._stop.set()
        with mock.patch.dict(ransomware._state), mock.patch.dict(ransomware._watch), \
                mock.patch.object(ransomware, "_stop", threading.Event()), mock.patch.object(w, "_disks_moved"), \
                mock.patch.object(w, "mark", lambda libc: ransomware._state.update(marks=["/srv"])), \
                mock.patch.object(w, "_canaries_moved", lambda: False), mock.patch.object(ransomware, "engines_running"), \
                mock.patch.object(w, "_round", one_round):
            w.run(None)
        self.assertEqual(rounds, [sorted(r for r, _other in pairs)])
        for r, _other in pairs:
            with self.assertRaises(OSError):
                os.fstat(r)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "needs root on Linux")
class TheRealKernel(unittest.TestCase):
    """Con el núcleo de verdad, sobre un tmpfs propio con una carpeta montada también en otro sitio."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", "--one-file-system", self.d])
        self.vol, self.data = os.path.join(self.d, "vol"), os.path.join(self.d, "datos")
        for path in (self.vol, self.data):
            os.mkdir(path)
        self.run_("mount", "-t", "tmpfs", "zz", self.vol)
        self.addCleanup(subprocess.run, ["umount", "-l", self.vol], capture_output=True)
        os.mkdir(os.path.join(self.vol, "sub"))
        self.run_("mount", "--bind", os.path.join(self.vol, "sub"), self.data)
        self.addCleanup(subprocess.run, ["umount", "-l", self.data], capture_output=True)
        self.w = ransomware.Watch([self.data])
        libc = self.w._libc()
        fd, _mode = ransomware._by_fid(libc, ransomware.FAN_REPORT_FID)
        if fd < 0:
            self.skipTest("este kernel no tiene avisos con identificador")
        self.addCleanup(os.close, fd)
        err = fidpaths.mark(libc, fd, ransomware.FAN_MARK_FILESYSTEM, CLOSE_WRITE, self.data)
        if err in (errno.ENODEV, errno.EOPNOTSUPP):
            self.skipTest("este tmpfs no tiene identificador")
        self.assertEqual(err, 0)
        self.w.wr_fd = fd
        self.w.places.watch([self.data])
        self.got = []
        self.w._written = lambda pid, path, mask=0: self.got.append((pid, path))

    def run_(self, *argv):
        out = subprocess.run(argv, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)

    def put(self, path):
        with open(path, "w", newline="\n") as f:
            f.write("hola")

    def look(self):
        self.w.handle_writes(os.read(self.w.wr_fd, 65536))
        return [path for _pid, path in self.got]

    def test_by_either_mount_the_path_is_the_watched_one(self):
        self.put(os.path.join(self.data, "a"))
        self.put(os.path.join(self.vol, "sub", "b"))
        self.assertEqual(self.look(), [os.path.join(self.data, "a"), os.path.join(self.data, "b")])

    def test_renamed_and_deleted(self):
        self.put(os.path.join(self.data, "a"))
        os.rename(os.path.join(self.data, "a"), os.path.join(self.data, "z"))
        self.put(os.path.join(self.data, "b"))
        os.unlink(os.path.join(self.data, "b"))
        self.assertEqual(self.look(), [os.path.join(self.data, "z"), os.path.join(self.data, "b")])

    def test_a_notice_nobody_has_read_does_not_hold_the_mount(self):
        self.put(os.path.join(self.data, "a"))
        for _ in range(100):                         # la cola del núcleo suelta su referencia al acabar de avisar
            out = subprocess.run(["umount", self.data], capture_output=True, text=True)
            if out.returncode == 0:
                break
            time.sleep(0.02)
        self.assertEqual(out.returncode, 0, out.stderr)

    def test_looking_leaves_nothing_open(self):
        self.put(os.path.join(self.data, "a"))
        before = len(os.listdir("/proc/self/fd"))
        self.assertTrue(self.look())
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        self.run_("umount", self.data)


if __name__ == "__main__":
    unittest.main()

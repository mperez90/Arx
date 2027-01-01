"""0.1.3 · custodia en btrfs: qué subvolúmenes tiene un disco, cuáles son copias de una carpeta y cuáles están dentro, y lo que
el libro de la custodia guarda de ellos. Con un disco de mentira que contesta como el núcleo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
import uuid  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import btrfstree as bt, custody, custody_cli, custodybook as cb, fusefence, hookmode  # noqa: E402
import _bpfvm  # noqa: E402
import test_013_custodybook as tcb  # noqa: E402

FSID = uuid.UUID("11111111-2222-3333-4444-555555555555")
DEV = 41                                       # 0:41, el del montaje, como lo ve el núcleo


def uid(n):
    return struct.pack(">IIII", 0xA, 0, 0, n)


class Disk:
    """Los árboles de un btrfs: contesta a las mismas llamadas, con los mismos tamaños."""

    def __init__(self, page=4096):
        self.page, self.items, self.dirs, self.asked = page, {}, {}, 0
        self.subvolume(5, 0, 0)

    def subvolume(self, sid, parent, dirid, of=0, name=b"", born=0, fixed=False, gen=None):
        raw = bytearray(439)
        struct.pack_into("<Q", raw, 208, int(fixed))
        struct.pack_into("<I", raw, 216, 1)
        raw[247:263] = uid(sid)
        if of:
            raw[263:279] = uid(of)
        struct.pack_into("<Q", raw, 303, born)
        self.items[(bt.ROOT_TREE, sid, bt.ROOT_ITEM, born if of else 0)] = bytes(raw)
        if parent:
            self.items[(bt.ROOT_TREE, sid, bt.ROOT_BACKREF, parent)] = struct.pack("<QQH", dirid, 2, len(name)) + name
        self.file(sid, bt.ROOT_INO, gen if gen is not None else born, sid if not of else of)

    def file(self, sid, ino, gen, otime=0):
        raw = bytearray(160)
        struct.pack_into("<Q", raw, 0, gen)
        struct.pack_into("<Q", raw, 148, otime)
        self.items[(sid, ino, bt.INODE_ITEM, 0)] = bytes(raw)

    def ioctl(self, _fd, code, buf):
        if code == bt.FS_INFO:
            buf[16:32] = FSID.bytes
        elif code == bt.INO_LOOKUP:
            sid, ino = struct.unpack_from("<2Q", buf)
            if (sid, ino) not in self.dirs:
                raise FileNotFoundError(errno.ENOENT, "no")
            path = self.dirs[sid, ino] + b"\0"
            buf[16:16 + len(path)] = path
        elif code == bt.TREE_SEARCH:
            self.asked += 1
            tree, o1, o2, f1, f2, _t1, _t2, k1, k2, limit = bt.SEARCH.unpack_from(buf)[:10]
            if tree != bt.ROOT_TREE and (bt.ROOT_TREE, tree, bt.ROOT_ITEM) not in {k[:3] for k in self.items}:
                raise FileNotFoundError(errno.ENOENT, "no")
            pos, n = bt.SEARCH.size, 0
            for (at, obj, kind, off), raw in sorted(self.items.items()):
                if at != tree or not (o1, k1, f1) <= (obj, kind, off) <= (o2, k2, f2):
                    continue
                if pos + bt.FOUND.size + len(raw) > self.page or n >= limit:
                    break
                bt.FOUND.pack_into(buf, pos, 0, obj, off, kind, len(raw))
                pos += bt.FOUND.size
                buf[pos:pos + len(raw)] = raw
                pos, n = pos + len(raw), n + 1
            struct.pack_into("<I", buf, 64, n)
        else:
            raise OSError(errno.ENOTTY, "no")


class WithDisk(unittest.TestCase):
    """@ (256) con la carpeta 300 dentro, que tiene el subvolumen 258; la instantánea 259 de @, y el 257, que no tiene que ver."""

    def setUp(self):
        self.d = d = Disk()
        d.subvolume(256, 5, 256, name=b"@", born=10)
        d.subvolume(257, 5, 256, name=b"@home", born=11)
        d.subvolume(258, 256, 300, name=b"dentro", born=20)
        d.subvolume(259, 5, 400, of=256, name=b"1", born=50, fixed=True, gen=10)
        d.dirs = {(256, 300): b"srv/", (259, 300): b"srv/", (5, 400): b"copias/"}
        for sid in (256, 259):
            d.file(sid, 300, 15, 1)
        d.file(5, 400, 9)
        self.patch(bt.fcntl, "ioctl", d.ioctl)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fd = os.open(self.tmp.name, os.O_RDONLY)
        self.addCleanup(os.close, self.fd)

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value, create=True)
        p.start()
        self.addCleanup(p.stop)
        return value


class TheTrees(WithDisk):
    def test_the_subvolumes_and_where_they_hang(self):
        subs, refs = bt.subvolumes(3), bt.places(3)
        self.assertEqual(sorted(subs), [5, 256, 257, 258, 259])
        self.assertEqual((subs[259].parent, subs[259].born, subs[259].fixed), (uid(256), 50, True))
        self.assertEqual((subs[256].parent, subs[256].fixed), (b"", False))
        self.assertEqual(refs[258], bt.Ref(256, 300, b"dentro"))
        self.assertEqual(bt.fsid(3), str(FSID))

    def test_more_than_fits_in_one_answer(self):
        for n in range(300, 340):
            self.d.subvolume(n, 5, 256, name=b"x%d" % n, born=n)
        self.assertEqual(len(bt.subvolumes(3)), 45)
        self.assertEqual(len(bt.places(3)), 44)
        self.assertGreater(self.d.asked, 6)

    def test_a_deleted_subvolume_does_not_count(self):
        key = (bt.ROOT_TREE, 257, bt.ROOT_ITEM, 0)
        raw = bytearray(self.d.items[key])
        struct.pack_into("<I", raw, 216, 0)
        self.d.items[key] = bytes(raw)
        self.assertNotIn(257, bt.subvolumes(3))

    def test_the_copy_is_the_same_file_and_a_chance_match_is_not(self):
        subs = bt.subvolumes(3)
        self.assertEqual(bt.twins(3, subs, 256, 300), ([259], []))
        self.d.file(257, 300, 15, 1)
        self.assertEqual(bt.twins(3, bt.subvolumes(3), 256, 300), ([259], [257]))
        self.d.file(257, 300, 16, 1)
        self.assertEqual(bt.twins(3, bt.subvolumes(3), 256, 300), ([259], []))

    def test_made_in_the_copy_after_it_was_taken(self):
        subs = bt.subvolumes(3)
        for sid in (256, 259):
            self.d.file(sid, 500, 60, 1)               # nacidos después de la instantánea: dos distintos
        self.assertEqual(bt.twins(3, subs, 256, 500), ([], [259]))

    def test_without_its_source_the_date_decides(self):
        self.d.subvolume(260, 5, 400, of=999, name=b"2", born=50, gen=10)
        self.d.file(260, 300, 15, 1)
        self.assertEqual(bt.twins(3, bt.subvolumes(3), 256, 300), ([259, 260], []))
        self.d.file(260, 300, 15, 2)
        self.assertEqual(bt.twins(3, bt.subvolumes(3), 256, 300), ([259], [260]))

    def test_a_top_without_uuid_says_nothing_of_where_its_snapshots_come_from(self):
        key = (bt.ROOT_TREE, 5, bt.ROOT_ITEM, 0)
        raw = bytearray(self.d.items[key])
        raw[247:263] = bytes(16)                       # as an old mkfs leaves it
        self.d.items[key] = bytes(raw)
        for sid, name in ((270, b"a"), (271, b"b")):
            self.d.subvolume(sid, 5, 400, of=5, name=name, born=60, gen=3)
            key = (bt.ROOT_TREE, sid, bt.ROOT_ITEM, 60)
            raw = bytearray(self.d.items[key])
            raw[263:279] = bytes(16)
            self.d.items[key] = bytes(raw)
        for sid in (5, 270, 271):
            self.d.file(sid, 600, 8, 1)
        self.assertEqual(bt.twins(3, bt.subvolumes(3), 5, 600), ([270, 271], []))
        self.assertEqual(bt.twins(3, bt.subvolumes(3), 270, 600), ([5, 271], []))
        self.d.file(271, 600, 8, 2)                    # another date: not the same one
        self.assertEqual(bt.twins(3, bt.subvolumes(3), 270, 600), ([5], [271]))

    def test_a_subvolume_deleted_meanwhile_is_an_error_of_the_disk(self):
        subs = bt.subvolumes(3)
        del subs[256]
        with self.assertRaises(OSError) as got:
            bt.twins(3, subs, 256, 300)
        self.assertEqual(got.exception.errno, errno.ESTALE)

    def test_each_thing_is_asked_once(self):
        for n in range(300, 330):
            self.d.subvolume(n, 5, 400, of=256, name=b"x%d" % n, born=n, gen=10)
            self.d.file(n, 300, 15, 1)
        subs = bt.subvolumes(3)
        n = self.d.asked
        for _ in range(3):
            self.assertEqual(len(bt.twins(3, subs, 256, 300)[0]), 31)
        self.assertLessEqual(self.d.asked - n, len(subs))

    def test_what_is_not_there(self):
        self.assertIsNone(bt.inode(3, 256, 999))
        self.assertIsNone(bt.inode(3, 999, 256))
        with self.assertRaises(OSError):
            bt.twins(3, bt.subvolumes(3), 256, 999)
        with self.assertRaises(OSError):
            bt.under(3, bt.places(3), 256, 999)

    def test_inside_and_around(self):
        self.d.subvolume(261, 258, 256, name=b"mas", born=30)
        self.d.dirs[256, 301] = b"srv2/"
        self.d.subvolume(262, 256, 301, name=b"otro", born=31)
        refs = bt.places(3)
        self.assertEqual(sorted(bt.under(3, refs, 256, 300)), [258, 261])
        self.assertEqual(sorted(bt.under(3, refs, 256, 256)), [258, 261, 262])
        self.assertEqual([x for x, _r in bt.around(refs, 261)], [261, 258, 256])
        self.assertEqual(bt.around(refs, 5), [])

    def test_which_comes_from_which(self):
        self.d.subvolume(263, 5, 400, of=259, name=b"3", born=70, gen=10)
        subs = bt.subvolumes(3)
        self.assertTrue(bt.descends(subs, 263, 256))
        self.assertFalse(bt.descends(subs, 256, 263))
        self.assertFalse(bt.descends(subs, 257, 256))


class WhatTheBookKeeps(WithDisk):
    def setUp(self):
        super().setUp()
        self.sub, self.live = 256, set()
        self.patch(cb, "_subvolume", lambda fd: self.sub)
        self.patch(cb, "_live_subvolumes", lambda dev: self.live)
        self.synced = self.patch(cb, "_sync", mock.Mock())
        self.r = cb.Root(1, DEV, 300, "/srv", True)

    def tree(self, ask=False, ino=300, gen=15):
        with mock.patch.object(cb.os, "open", side_effect=lambda *a, **k: os.dup(self.fd)):
            return cb._tree(self.fd, cb.ROOT_KEY.pack(ino, DEV, gen), self.r._replace(ino=ino), ask)

    def test_the_folder_its_copies_and_what_is_inside(self):
        t, copies = self.tree(ask=True)
        self.assertEqual((t.sub, copies), (256, ["copias/1"]))
        self.assertEqual(t.inside, {258: cb.ROOT_KEY.pack(256, DEV, 20)})
        self.assertEqual(set(t.marks.values()), {0})
        self.assertIn(cb.ROOT_KEY.pack(0, DEV, cb.IS_BTRFS), t.marks)
        self.assertIn(cb.ROOT_KEY.pack(256 | cb.AROUND, DEV, 10), t.marks)
        self.synced.assert_called_once()

    def test_it_only_writes_to_the_disk_when_it_is_put_in_custody(self):
        self.tree()
        self.synced.assert_not_called()

    def test_another_file_with_the_same_number(self):
        self.d.file(257, 300, 15, 1)
        for ask in (True, False):
            with self.assertRaises(cb.Refused) as got:
                self.tree(ask)
            self.assertIn("@home", str(got.exception))

    def test_the_same_number_inside_the_folder_itself(self):
        self.d.file(258, 300, 15, 1)
        self.assertEqual(self.tree(ask=True)[1], ["copias/1"])

    def test_a_match_with_one_that_is_inside(self):
        self.d.subvolume(264, 5, 256, name=b"par", born=20)       # nacido a la vez que el de dentro
        with self.assertRaises(cb.Refused):
            self.tree(ask=True)
        t = self.tree()[0]
        self.assertEqual((t.inside, t.without({})), ({}, ["@/srv/dentro"]))       # sigue cerrado por su ruta, y se dice

    def test_a_copy_that_is_in_use(self):
        self.live = {259}
        self.assertEqual(self.tree(ask=True)[1], ["copias/1"])    # sale de esta: se cierra con ella
        self.sub, self.live = 259, {256}
        with self.assertRaises(cb.Refused) as got:
            self.tree(ask=True)
        self.assertIn("@", str(got.exception))
        self.tree()                                               # la que ya está en custodia no se suelta por eso

    def test_too_many_inside(self):
        with mock.patch.object(cb, "MAX_SUBVOLS", 0), self.assertRaises(cb.Refused):
            self.tree(ask=True)

    def test_what_gets_no_key_is_known_by_its_path(self):
        self.d.subvolume(261, 258, 256, name=b"mas", born=30)
        t = self.tree()[0]
        self.assertEqual((len(t.inside), t.without(t.inside.values())), (2, []))
        self.assertEqual(t.without([t.inside[258]]), ["@/srv/dentro/mas"])
        with mock.patch.object(cb, "MAX_SUBVOLS", 1):
            t = self.tree()[0]
        self.assertEqual((len(t.inside), len(t.without(t.inside.values()))), (1, 1))

    def test_the_marks_do_not_open_the_filter_of_folders(self):
        inos, _devs = cb._bits([cb.ROOT_KEY.pack(300 | cb.HOLDS, DEV, 1), cb.ROOT_KEY.pack(256 | cb.AROUND, DEV, 1)])
        self.assertEqual(inos, 0)

    def test_before_it_closes(self):
        key = cb.ROOT_KEY.pack(300, DEV, 15)
        self.patch(cb.Book, "_resolve", staticmethod(lambda r: (os.dup(self.fd), key, r)))
        with mock.patch.object(cb, "_on_btrfs", return_value=False), mock.patch.object(cb, "_tree") as tree:
            self.assertEqual(cb.Book.copies_of("/srv", 300, True), [])
            tree.assert_not_called()
        with mock.patch.object(cb, "_on_btrfs", return_value=True):
            with mock.patch.object(cb, "_tree", return_value=(None, ["x"])):
                self.assertEqual(cb.Book.copies_of("/srv", 300, True), ["x"])
            with mock.patch.object(cb, "_tree", side_effect=OSError(errno.EIO, "roto")), self.assertRaises(cb.Refused) as got:
                cb.Book.copies_of("/srv", 300, True)
            self.assertIn("roto", str(got.exception))

    def test_the_handle_of_a_file(self):
        with mock.patch.object(cb, "_handle", return_value=(cb.BTRFS_FID, struct.pack("<QQI", 300, 256, 15))):
            self.assertEqual(cb._generation(3, "btrfs", 300), 15)
            with self.assertRaises(OSError):
                cb._generation(3, "btrfs", 301)


class WhichDiskHasANumber(unittest.TestCase):
    def ask(self, mounts, real=None):
        """The file system that answers for 0:5. `mounts`: (folder, number, what `fsid` says there)."""
        with tempfile.TemporaryDirectory() as d:
            said = {}
            for name, _dev, said_by in mounts:
                os.makedirs(f"{d}/{name}", exist_ok=True)
                said[os.stat(f"{d}/{name}").st_ino] = said_by
            with mock.patch.object(cb, "_mounts", lambda who: [(f"{d}/{n}", f"0:{dev}", "/", "btrfs") for n, dev, _u in mounts]), \
                    mock.patch.object(cb.b, "super_dev_of", lambda fd: (real or {}).get(said[os.fstat(fd).st_ino])), \
                    mock.patch.object(bt, "fsid", lambda fd: said[os.fstat(fd).st_ino]):
                return cb._btrfs_id(os.makedev(0, 5))

    def test_one_with_another_disk_on_top_does_not_answer(self):
        self.assertEqual(self.ask([("a", 5, "A"), ("b", 5, "A"), ("a", 7, "B")]), "A")
        self.assertEqual(self.ask([("a", 5, "A"), ("a", 7, "B")]), "")
        self.assertEqual(self.ask([("a", 7, "B"), ("a", 5, "A")]), "A")

    def test_nor_one_below_a_folder_with_another_disk_on_top(self):
        self.assertEqual(self.ask([("a/x", 5, "B"), ("b", 5, "A"), ("a", 7, "C")], {"A": 5, "B": 7}), "A")


class Subvolumes(unittest.TestCase):
    """Al mirar una carpeta: un subvolumen de su mismo montaje es parte de ella; lo montado encima, no."""

    def look(self, ino, same):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(d + "/sub")
            open(d + "/sub/a", "w").close()
            os.link(d + "/sub/a", d + "/sub/b")
            dev, real = os.stat(d).st_dev, os.scandir

            class Entry:
                def __init__(self, e):
                    self.name, self.path, self.e = e.name, e.path, e

                def stat(self, follow_symlinks=True):
                    st = self.e.stat(follow_symlinks=follow_symlinks)
                    at = ino if self.name == "sub" else st.st_ino
                    return os.stat_result((st.st_mode, at, dev + 1, st.st_nlink, *st[4:]))

            class Scan(list):
                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return None

            def scan(at):
                with real(at) as it:
                    return Scan(Entry(e) for e in it)
            with mock.patch.object(os, "scandir", scan), mock.patch.object(custody, "_same_mount", return_value=same):
                got = custody.survey(d, dev, pause=0)
            return got and got[0]

    def test_what_is_part_of_it(self):
        self.assertIsNone(self.look(256, True))
        self.assertEqual(self.look(256, False), "mount")
        self.assertEqual(self.look(257, True), "mount")

    def test_the_same_mount(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(d + "/a")
            from arx import textio
            for ids, want in (((7, 7), True), ((7, 8), False), ((None, None), False)):
                with mock.patch.object(textio, "fd_mnt_id", side_effect=ids):
                    self.assertIs(custody._same_mount(d, d + "/a"), want)
            self.assertFalse(custody._same_mount(d, d + "/no"))


class ItsDisks(unittest.TestCase):
    def test_each_disk_is_looked_at(self):
        with tempfile.TemporaryDirectory() as d:
            base = f"{d}/btrfs/{FSID}/devices"
            os.makedirs(base)
            os.makedirs(f"{d}/btrfs/features")
            for n, kind in (("dm-0", "CRYPT-LUKS2-x"), ("dm-1", "LVM-x")):
                os.makedirs(f"{d}/block/{n}/dm")
                with open(f"{d}/block/{n}/dm/uuid", "w", encoding="ascii", newline="\n") as f:
                    f.write(kind)
            os.symlink(f"{d}/block/dm-0", base + "/dm-0")
            where = {"fstype": "btrfs", "source": "/dev/dm-0"}
            with mock.patch.object(fusefence, "mount_of_fd", side_effect=lambda fd: where):
                self.assertIs(custody_cli._encrypted(d, d + "/nada", d + "/btrfs"), True)
                os.symlink(f"{d}/block/dm-1", base + "/dm-1")
                self.assertIs(custody_cli._encrypted(d, d + "/nada", d + "/btrfs"), False)
                for where in ({"fstype": "btrfs", "source": "/dev/dm-9"}, {"fstype": "tmpfs", "source": "dm-0"}, None):
                    self.assertIsNone(custody_cli._encrypted(d, d + "/nada", d + "/btrfs"))

    def test_the_services_that_read_its_tables_are_named(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("snapperd.service", "otra.service"):
                with open(f"{d}/{name}", "w", encoding="ascii", newline="\n") as f:
                    f.write("[Service]\n")
            for kind, want in (("btrfs", ["snapperd.service"]), ("ext4", [])):
                with mock.patch.object(fusefence, "mount_of_fd", side_effect=lambda fd, kind=kind: {"fstype": kind}):
                    self.assertEqual(custody_cli.table_readers(d, (d + "/nada", d)), want)
            self.assertEqual(custody_cli.table_readers(d + "/no", (d,)), [])
            args = argparse.Namespace(path=d, roles="admin", accounts="")
            out = io.StringIO()
            with mock.patch.object(custody_cli, "table_readers", return_value=["snapperd.service"]), \
                    mock.patch.object(custody_cli, "_pass", return_value=None), contextlib.redirect_stdout(out):
                self.assertEqual(custody_cli._add(args), 1)
            self.assertIn(f"  sudo arx custody reader add snapperd.service {d}\n", out.getvalue())


# ── las órdenes que se miran ─────────────────────────────────────────────────
def order(nr, size=4096, write=True, read=False):
    """El número de una orden de btrfs, como _IOC del núcleo."""
    return (2 if read else 0) << 30 | (1 if write else 0) << 30 | size << 16 | 0x94 << 8 | nr


SEARCH, SEARCH_V2 = order(17, 4096, read=True), order(17, 112, read=True)
SEND, SEND_32 = order(38, 72), order(38, 68)
SUBVOL, SNAP, SUBVOL_2, SNAP_2 = order(14), order(1), order(24), order(23)
DESTROY, DESTROY_ID = order(15), order(63)
HARMLESS = {"FS_INFO": order(31, 1024, False, True), "SPACE_INFO": order(20, 16, read=True), "INO_LOOKUP": order(18, read=True),
            "SCRUB": order(27, 1024, read=True), "BALANCE": order(32, 1024, read=True), "SUBVOL_GETFLAGS": order(25, 8, False, True),
            "GET_SUBVOL_INFO": order(60, 504, False, True), "GET_SUBVOL_ROOTREF": order(61, 4096, read=True), "FITRIM": 0xC0185879,
            "FIONREAD": 0x541B}
OTHER_DEV = 42
FILE, SUPER, INODES, DENTRIES = 0x30000, 0x31000, 0x40000, 0x50000


class Orders(unittest.TestCase):
    """Los programas, en el intérprete: en el disco DEV, la carpeta 300 (número 1) del subvolumen @, que cuelga de la raíz del
    disco (256 de generación 4)."""
    ME, GATE = 4242, 77

    def setUp(self):
        k = cb.ROOT_KEY.pack
        self.roots = {k(300, DEV, 15): 1, k(0, DEV, cb.IS_BTRFS): 0, k(256 | cb.AROUND, DEV, 10): 0, k(256 | cb.HOLDS, DEV, 4): 0}
        self.readers: dict = {}
        self.rooms: dict = {}
        self.marks: dict = {}
        self.pid = 100

    def machine(self):
        ino, dev = cb._bits(self.roots)
        maps = {tcb.FDS[n]: _bpfvm.HashMap(spec[1], spec[2]) for n, spec in cb.MAPS.items()}
        maps[tcb.FDS["state"]].items = {bytes(4): cb.STATE.pack(len(self.rooms), ino, dev, len(self.readers), 1, 2, 3, 0)}
        maps[tcb.FDS["roots"]].items = {k: struct.pack("<I", v) for k, v in self.roots.items()}
        maps[tcb.FDS["readers"]].items = {cb.READER_KEY.pack(*k): struct.pack("<I", 1) for k in self.readers}
        maps[tcb.FDS["rooms"]].items = {struct.pack("<Q", c): cb.ROOM_VAL.pack(r, 0) for c, r in self.rooms.items()}
        maps[tcb.FDS["marks"]].items = {struct.pack("<I", t): struct.pack("<Q", c) for t, c in self.marks.items()}
        maps[tcb.FDS["gates"]].items = {struct.pack("<I", self.GATE): struct.pack("<Q", 1)}
        vm = _bpfvm.VM(maps, pid=self.pid)
        vm.cgroup = self.ME
        self.word(vm, _bpfvm.TASK + tcb.OFF["group_leader"], _bpfvm.TASK)
        self.made = 0
        for n, d in ((0, DEV), (1, OTHER_DEV)):
            self.word(vm, SUPER + 0x100 * n + tcb.OFF["s_dev"], d, 4)
        return vm

    @staticmethod
    def word(vm, at, value, size=8):
        vm.put(at, value.to_bytes(size, "little"))

    def dentry(self, vm, path, dev=DEV):
        """La entrada de esa ruta: (inodo, generación) desde la raíz. Un inodo None: aún no existe."""
        up = 0
        for ino, gen in path:
            self.made += 1
            at, node = DENTRIES + 0x200 * self.made, INODES + 0x200 * self.made
            sb = SUPER + (0 if dev == DEV else 0x100)
            self.word(vm, at + tcb.OFF["d_sb"], sb)
            self.word(vm, at + tcb.OFF["d_parent"], up or at)
            if ino is not None:
                self.word(vm, at + tcb.OFF["d_inode"], node)
                self.word(vm, node + tcb.OFF["i_ino"], ino)
                self.word(vm, node + tcb.OFF["i_gen"], gen, 4)
                self.word(vm, node + tcb.OFF["i_mode"], 0x41ED, 2)
            up = at
        return up

    def run_it(self, vm, hook):
        """(lo que contesta, la marca de lo anotado)."""
        for mode in ("fmodret", "lsm"):
            with mock.patch.object(hookmode, "mode", lambda m=mode: m):
                got = vm.run(cb.program(hook, {**tcb.OFF, "event_in_mode": False, "setattr_dentry": 0}, tcb.FDS))
        noted = [struct.unpack_from("<I", v, 8)[0] for v in vm.items(tcb.FDS["tries"]).values()]
        return got, cb.OPS[noted[0]] if noted else None

    TOP, AT, IN = [(256, 4)], [(256, 4), (256, 10)], [(256, 4), (256, 10), (300, 15)]

    def order(self, cmd, path=None, dev=DEV, hook="file_ioctl"):
        vm = self.machine()
        self.word(vm, FILE + tcb.OFF["f_dentry"], self.dentry(vm, path or self.TOP, dev))
        vm.put(_bpfvm.CTX, struct.pack("<3Q", FILE, cmd, 0))
        return self.run_it(vm, hook)

    def rename(self, old, new, old_dir=1, new_dir=1, hook="inode_rename"):
        vm = self.machine()
        vm.put(_bpfvm.CTX, struct.pack("<6Q", 0x60000 + old_dir, self.dentry(vm, old), 0x60000 + new_dir, self.dentry(vm, new), 0, 0))
        return self.run_it(vm, hook)


class WhatIsAskedOfTheDisk(Orders):
    def test_its_tables_and_a_whole_subvolume(self):
        for cmd in (SEARCH, SEARCH_V2, SEND, SEND_32):
            for hook in cb.DISK_HOOKS:
                self.assertEqual(self.order(cmd, hook=hook), (-1, "read"), hex(cmd))
            self.assertEqual(self.order(cmd, [*self.TOP, (257, 8)]), (-1, "read"))
            self.assertEqual(self.order(cmd, dev=OTHER_DEV), (0, None))
            self.assertEqual(self.order(cmd | 0xFFFF << 32), (-1, "read"))          # solo cuentan los 32 bits de la orden

    def test_the_rest_goes_on(self):
        for name, cmd in HARMLESS.items():
            self.assertEqual(self.order(cmd), (0, None), name)

    def test_the_gate_can(self):
        self.pid = self.GATE
        for cmd in (SEARCH, SEND, DESTROY_ID):
            self.assertEqual(self.order(cmd), (0, None))

    def test_a_reader_of_everything_on_that_disk(self):
        self.readers = {(self.ME, 1, 0): 1, (self.ME, 0, 0): 1}
        self.assertEqual(self.order(SEARCH), (-1, "read"))
        for cg in (self.ME, self.ME + 2):                                           # el suyo, o uno que lo contiene
            self.readers = {(cg, DEV, cb.WHOLE_DISK): 1}
            self.assertEqual((self.order(SEARCH), self.order(SEND)), ((0, None), (0, None)))
            self.assertEqual(self.order(DESTROY_ID), (-1, "names"))
        self.readers = {(self.ME, OTHER_DEV, cb.WHOLE_DISK): 1}
        self.assertEqual(self.order(SEARCH), (-1, "read"))

    def test_a_folder_with_the_number_of_the_disk_is_not_the_disk(self):
        self.readers = {(self.ME, DEV, 0): 1}
        self.assertEqual(self.order(SEARCH), (-1, "read"))

    def test_a_room_does_not(self):
        self.rooms, self.marks = {900: 1}, {self.pid: 900}
        self.readers = {(self.ME, DEV, cb.WHOLE_DISK): 1}
        for cmd in (SEARCH, SEND, DESTROY_ID, SUBVOL, SNAP):
            self.assertEqual(self.order(cmd), (-1, "leave"))

    def test_nothing_in_custody_on_a_btrfs(self):
        self.roots = {cb.ROOT_KEY.pack(300, DEV, 15): 1}
        self.assertEqual(self.order(SEARCH), (0, None))


class SubvolumesOfAFolder(Orders):
    def test_none_is_made_inside(self):
        for cmd in (SUBVOL, SUBVOL_2, SNAP, SNAP_2, DESTROY):
            self.assertEqual(self.order(cmd, self.IN), (-1, "names"), hex(cmd))
            self.assertEqual(self.order(cmd, [*self.IN, (400, 16)]), (-1, "names"))

    def test_outside_they_are(self):
        for cmd in (SUBVOL, SUBVOL_2, SNAP, SNAP_2):
            for at in (self.TOP, self.AT, [*self.TOP, (500, 9)]):
                self.assertEqual(self.order(cmd, at), (0, None))

    def test_the_one_that_holds_it_is_not_removed(self):
        self.assertEqual(self.order(DESTROY, self.TOP), (-1, "names"))
        self.assertEqual(self.order(DESTROY, self.AT), (0, None))                   # cuelga de otra carpeta
        self.assertEqual(self.order(DESTROY, [*self.TOP, (500, 9)]), (0, None))
        self.assertEqual(self.order(DESTROY, self.TOP, dev=OTHER_DEV), (0, None))
        self.assertEqual(self.order(DESTROY_ID, self.AT), (-1, "names"))

    def test_nor_moved_to_another_folder(self):
        new = [*self.TOP, (None, 0)]
        self.assertEqual(self.rename(self.AT, new, 1, 2), (-1, "names"))
        self.assertEqual(self.rename([*self.TOP, (257, 8)], self.AT, 2, 1), (-1, "names"))       # un intercambio
        self.assertEqual(self.rename(self.AT, new), (0, None))                      # otro nombre en la misma
        self.assertEqual(self.rename([*self.TOP, (256, 11)], new, 1, 2), (0, None))              # otro subvolumen


class WithBook(tcb.WithKernel):
    """El libro entero, con la carpeta ONE en un btrfs y TWO en otro disco."""

    def setUp(self):
        super().setUp()
        self.path = self.set("one")
        self.on = {tcb.ONE.dev}
        self.dev_of: dict = {}
        resolve = self._resolve

        def look(r):
            fd, key, r = resolve(r)
            self.dev_of[fd] = r.dev
            return fd, key, r
        self.patch(cb.Book, "_resolve", staticmethod(look))
        self.patch(cb, "_on_btrfs", lambda fd: self.dev_of.get(fd) in self.on)
        self.patch(cb, "_disk_of", lambda key, r: r.dev)
        self.tree = mock.Mock(side_effect=lambda fd, key, r, ask=False: (
            cb.Tree(256, {}, {cb.ROOT_KEY.pack(256 | cb.AROUND, r.dev, 10): 0}), []))
        self.patch(cb, "_tree", self.tree)
        self.book = cb.Book(self.keeper(self.path))
        self.two = tcb.TWO._replace(dev=9)

    HAS = [cb.PIN + h for h in cb.DISK_HOOKS]

    def there(self):
        return [n for n in self.HAS if n in self.pins(self.path)]

    def whole(self):
        return {(cg, n) for cg, n, w in map(cb.READER_KEY.unpack, self.k.map_items(self.book.maps["readers"], 0, 0)) if w}

    def zeros(self):
        return {d for (_i, d, _g), v in self.keys().items() if not v}

    def keys(self):
        return {cb.ROOT_KEY.unpack(k): v for k, v in self.book._real_keys().items()}

    def again(self):
        self.book._retry_at = 0.0
        with contextlib.redirect_stdout(None):
            self.book._retry()


class TheProgramOfTheDisk(WithBook):
    def test_only_while_there_is_something_on_a_btrfs(self):
        self.book.set_roots([self.two])
        self.assertEqual((self.there(), self.tree.call_count), ([], 0))
        self.book.set_roots([self.two, tcb.ONE])
        self.assertEqual((self.there(), self.book.absent()), (self.HAS, {}))
        n = self.k.progs
        self.book.set_roots([self.two, tcb.ONE])
        self.assertEqual(self.k.progs, n)
        self.book.set_roots([self.two])
        self.assertEqual((self.there(), self.book.active()), ([], True))

    def test_the_kernel_without_the_second_one(self):
        self.patch(cb.Book, "_offsets", staticmethod(lambda: {"hooks": dict.fromkeys((*cb.HOOKS, cb.ENTER_HOOK, "file_ioctl"), 1)}))
        self.book.set_roots([tcb.ONE])
        self.assertEqual((self.there(), self.book.absent()), (self.HAS[:1], {}))

    def test_if_it_cannot_be_put_it_is_said_and_the_rest_decides(self):
        self.patch(cb.Book, "_offsets", staticmethod(lambda: {"hooks": dict.fromkeys((*cb.HOOKS, cb.ENTER_HOOK), 1)}))
        self.book.set_roots([self.two, tcb.ONE])
        self.assertEqual((self.there(), self.book.active(), list(self.book.absent())), ([], True, [tcb.ONE.id]))
        self.assertIn("file_ioctl", self.book.absent()[tcb.ONE.id])
        self.assertIn(cb.PIN + "file_open", self.pins(self.path))

    def test_the_next_gate_puts_its_own(self):
        self.book.set_roots([tcb.ONE])
        self.book.handover()
        nxt, n = cb.Book(self.keeper(self.path)), self.k.progs
        asked = []

        def tree(fd, key, r, ask=False):
            asked.append(self.k.progs > n)
            if not asked[-1]:
                raise PermissionError(errno.EPERM, "no")
            return cb.Tree(256, {}, {}), []
        self.tree.side_effect = tree
        nxt.set_roots([tcb.ONE])
        self.assertEqual((asked, nxt.absent(), self.there(), nxt._unread), ([False, True], {}, self.HAS, False))
        self.assertEqual(self.k.progs - n, len(cb.HOOKS) + len(cb.DISK_HOOKS))

    def test_tables_that_cannot_be_read_are_tried_again(self):
        self.tree.side_effect = OSError(errno.EIO, "no")
        self.book.set_roots([tcb.ONE])
        self.assertEqual((self.book._unread, self.book.active(), self.there()), (True, True, self.HAS))
        self.assertTrue(self.swallowed)

    def test_who_reads_the_whole_disk(self):
        other = tcb.TWO._replace(dev=tcb.ONE.dev)
        self.book.set_roots([tcb.ONE, other])
        self.book.set_readers({77: {1}, 78: {1, 2}})
        self.assertEqual(self.whole(), {(78, tcb.ONE.dev)})
        self.book.set_roots([tcb.ONE])
        self.assertEqual(self.whole(), {(77, tcb.ONE.dev), (78, tcb.ONE.dev)})
        self.on = set()
        self.book.set_roots([self.two])
        self.assertEqual(self.whole(), set())

    def test_readers_without_room_for_the_disk_are_told(self):
        self.patch(cb, "MAX_READERS", 5)
        self.book.set_roots([tcb.ONE])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.book.set_readers({77: {1}, 78: {1}})
        self.assertEqual(len(self.whole()), 1)
        self.assertIn("1 de los servicios", self.book.notes()[1])
        self.assertIn("1 de los servicios", out.getvalue())
        self.assertEqual(self.book.look()[2], self.book.notes())
        self.book.set_readers({77: {1}})
        self.assertEqual((len(self.whole()), self.book.notes()), (1, {}))

    def test_a_disk_left_without_folders_is_not_looked_at(self):
        self.book.set_roots([tcb.ONE, self.two])
        self.gone.add(self.two.path)
        self.book.set_roots([self.two])                # the other one is not there, and stays closed
        self.assertEqual((self.there(), self.zeros() & self.on, list(self.book.absent())), ([], set(), [self.two.id]))
        self.assertIn(self.two.id, self.keys().values())

    def test_nor_one_whose_only_folder_is_refused(self):
        self.tree.side_effect = cb.Refused("no", errno.EEXIST)
        self.book.set_roots([tcb.ONE, self.two])
        self.assertEqual((self.there(), self.zeros() & self.on, list(self.book.absent())), ([], set(), [tcb.ONE.id]))

    def test_the_reason_of_the_first_round_does_not_stay(self):
        guard, said = self.book._guard_disks, []

        def once(renew):
            said.append(1)
            return "not yet" if len(said) == 1 else guard(renew)
        self.patch(self.book, "_guard_disks", once)
        self.tree.side_effect = [PermissionError(errno.EPERM, "no"), (cb.Tree(256, {}, {}), [])]
        self.book.set_roots([tcb.ONE])
        self.assertEqual((len(said), self.book.absent()), (2, {}))

    def test_tables_that_cannot_be_read_are_told(self):
        self.tree.side_effect = OSError(errno.EIO, "disk error")
        with contextlib.redirect_stdout(None):
            self.book.set_roots([tcb.ONE])
        self.assertIn("disk error", self.book.notes()[1])
        self.assertEqual(self.book.absent(), {})
        self.tree.side_effect = [(cb.Tree(256, {}, {}), [])]
        self.again()
        self.assertEqual((self.book.notes(), self.book._unread), ({}, False))

    def test_the_tables_are_not_read_again_while_nothing_changes(self):
        self.gone.add(self.two.path)
        self.book.set_roots([tcb.ONE, self.two])       # with one that is not there, it looks again every time
        n = self.tree.call_count
        for _ in range(4):
            self.again()
        self.assertEqual(self.tree.call_count, n)
        self.book.set_roots([tcb.ONE, self.two])
        self.assertEqual(self.tree.call_count, n + 1)

    def test_one_that_is_refused_is_read_less_and_less(self):
        self.tree.side_effect = cb.Refused("no", errno.EEXIST)
        self.book.set_roots([tcb.ONE])
        n, now, waits = self.tree.call_count, cb.time.monotonic(), []
        with mock.patch.object(cb.time, "monotonic", lambda: now):
            for _ in range(400):
                now += 30
                before = self.tree.call_count
                self.again()
                self.assertEqual(self.book.absent(), {1: "no"})
                if self.tree.call_count > before:
                    waits.append(now)
        gaps = [round(y - x) for x, y in zip(waits, waits[1:])]
        self.assertEqual(self.tree.call_count - n, len(waits))
        self.assertLess(len(waits), 12)
        self.assertEqual(gaps, sorted(gaps))
        self.assertLessEqual(gaps[-1], cb.Book.HUNT_AGAIN_S + 30)
        self.tree.side_effect = [(cb.Tree(256, {}, {}), [])]
        self.book.set_roots([tcb.ONE])                 # asked for by somebody: now
        self.assertEqual(self.book.absent(), {})


class WithManyInside(WithBook):
    """Folders with many subvolumes inside: each has a key while there is room for it."""

    def setUp(self):
        super().setUp()
        self.many, self.first = {}, 1000
        self.other = tcb.TWO._replace(dev=tcb.ONE.dev)
        self.tree.side_effect = lambda fd, key, r, ask=False: (cb.Tree(
            256, {n: cb.ROOT_KEY.pack(256, r.dev, self.first + r.id * 10000 + n) for n in range(self.many.get(r.id, 0))},
            {cb.ROOT_KEY.pack(0, r.dev, cb.IS_BTRFS): 0}, {n: f"@/{r.id}/{n}" for n in range(self.many.get(r.id, 0))}), [])
        update, self.most = self.k.map_update, 0

        def count(fd, k, v, flags=0):
            update(fd, k, v, flags)
            if self.book.maps and fd == self.book.maps["roots"]:
                self.most = max(self.most, len(self.k.map_items(fd, 0, 0)))
        self.patch(cb.b, "map_update", count)

    def put(self, *roots):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.book.set_roots(list(roots))
        return out.getvalue()

    def inside(self, i):
        return sum(v == i for v in self.keys().values()) - 1

    def test_what_does_not_fit_is_told(self):
        self.many = {1: 256, 2: 256}
        said = self.put(tcb.ONE, self.other)           # as a gate that starts, with both already in custody
        lack = 256 - self.inside(2)
        self.assertEqual((self.inside(1), self.book.absent(), list(self.book.notes())), (256, {}, [2]))
        self.assertGreater(lack, 0)
        self.assertIn(f"{lack} subvolúmenes", self.book.notes()[2])
        self.assertIn("@/2/255" if lack < 6 else "...", self.book.notes()[2])
        self.assertIn(self.book.notes()[2], said)
        self.assertEqual(self.put(tcb.ONE, self.other), "")
        self.put(self.other)
        self.assertEqual((self.inside(2), self.book.notes()), (256, {}))

    def test_one_that_does_not_fit_whole_is_not_put_in_custody(self):
        self.many = {1: 256, 2: 256}
        self.put(tcb.ONE)
        said = self.put(tcb.ONE, self.other)
        self.assertEqual((list(self.book.absent()), self.book.notes()), ([2], {}))
        self.assertIn("no caben", self.book.absent()[2])
        self.assertNotIn("instantáneas", said)
        self.put(tcb.ONE)
        self.assertEqual((self.inside(1), self.inside(2), self.book.absent()), (256, -1, {}))
        self.many[2] = 200
        self.put(tcb.ONE, self.other)
        self.assertEqual((self.inside(2), self.book.absent()), (200, {}))

    def test_the_ones_already_there_count(self):
        self.many = {1: 200}
        for n in range(1, 8):
            self.first = n * 1000
            self.put(tcb.ONE)
        self.assertLessEqual(self.most, cb.MAPS["roots"][3] // 2 + 2)
        self.assertIn("200 subvolúmenes", self.book.notes()[1])

    def test_the_whole_map_is_never_exceeded(self):
        self.many = {1: 256, 2: 200}
        self.put(tcb.ONE, self.other)
        rooms = {cb.ROOT_KEY.pack(n, 77, 7): cb.TMP_BIT + 1 for n in range(1, 500)}
        self.book._put_keys({**self.book._real_keys(), **rooms})
        self.first += 5000                             # the key of a folder and those inside, all new
        self.key[tcb.ONE.path] = self.key[self.other.path] = 6
        self.on = {5, 6}
        self.disk.update({5: "", 6: "disco-5"})
        self.put(tcb.ONE, self.other)
        self.assertLessEqual(self.most, cb.MAPS["roots"][3])
        self.assertEqual((self.inside(1), self.inside(2), self.book.notes()), (256, 200, {}))      # in the room of the old ones

    def test_one_that_gets_no_key_for_another_reason_is_told(self):
        self.tree.side_effect = lambda fd, key, r, ask=False: (cb.Tree(256, {}, {}, {258: "@/srv/dentro"}), [])
        self.assertIn("@/srv/dentro", self.put(tcb.ONE))
        self.assertIn("@/srv/dentro", self.book.notes()[1])
        self.assertEqual(self.book.absent(), {})


class AnotherNumber(WithBook):
    """The disk of the folder is mounted again and gets another number."""
    OLD, NEW = tcb.ONE.dev, 6

    def setUp(self):
        super().setUp()
        self.top = tcb.ONE._replace(ino=256, fs="")
        self.on = {self.OLD, self.NEW}
        self.patch(cb, "_mounted", lambda dev: self.disk.get(dev, "x") != "")

    def remount(self, uuid="disco-5", old=""):
        self.key[self.top.path] = self.NEW
        self.disk.update({self.OLD: old, self.NEW: uuid})

    def mine(self):
        return {k[1] for k, v in self.keys().items() if v == self.top.id}

    def test_the_top_of_a_subvolume_is_closed_again(self):
        for ino in (256, 300):
            with self.subTest(ino):
                self.disk.clear()
                self.key.clear()
                book = self.book
                r = self.top._replace(ino=ino, id=ino, path=f"/srv/{ino}")
                book.set_roots([r])
                self.key[r.path] = self.NEW
                self.disk.update({self.OLD: "", self.NEW: "disco-5"})
                self.again()
                self.assertEqual(book.absent(), {})
                self.assertEqual({k[:2] for k, v in self.keys().items() if v == ino}, {(ino, self.NEW)})
                self.assertEqual(self.zeros(), {self.NEW})

    def test_the_number_of_now_is_known_while_it_is_closed(self):
        self.assertIsNone(self.book.device(self.top.id))
        self.book.set_roots([self.top])
        self.assertEqual(self.book.device(self.top.id), self.OLD)
        self.assertIsNone(self.book.device(self.top.id + 1))
        self.remount()
        self.assertIsNone(self.book.device(self.top.id))              # what is there now is not closed yet
        self.again()
        self.assertEqual(self.book.device(self.top.id), self.NEW)
        self.gone.add(self.top.path)
        self.assertIsNone(self.book.device(self.top.id))

    def test_another_subvolume_in_its_place_is_not_it(self):
        self.book.set_roots([self.top])
        self.remount(uuid="other")
        self.again()
        self.assertEqual((list(self.book.absent()), self.NEW in self.mine()), ([1], False))
        self.assertNotIn("sigue cerrada", self.book.absent()[1])
        self.book._lost = {1: (1e-9, 60.0)}
        self.book._hunt()
        self.assertNotIn("sigue cerrada", self.book.absent()[1])

    def test_still_closed_while_its_disk_has_its_number(self):
        self.book.set_roots([self.top])
        self.gone.add(self.top.path)
        self.again()
        self.assertIn("sigue cerrada", self.book.absent()[1])
        self.disk[self.OLD] = ""
        self.again()
        self.assertNotIn("sigue cerrada", self.book.absent()[1])
        self.assertEqual(self.mine(), {self.OLD})      # it may come back with the same one

    def test_a_number_that_passes_to_another_disk(self):
        self.book.set_roots([self.top])
        self.gone.add(self.top.path)
        self.disk[self.OLD] = "other"
        self.again()
        self.assertEqual((self.mine(), self.there()), (set(), []))
        self.gone.clear()                              # and it comes back with a third one
        self.remount(old="other")
        self.again()
        self.assertEqual((self.book.absent(), self.mine()), ({}, {self.NEW}))

    def test_a_new_gate_removes_the_old_number(self):
        for ino in (256, 300):
            for free in (True, False):
                with self.subTest(ino=ino, free=free):
                    self.disk.clear()
                    self.key.clear()
                    r = self.top._replace(ino=ino, fs="disco-5")
                    book = cb.Book(self.keeper(self.set(f"{ino}-{free}")))
                    book.set_roots([r])
                    book.handover()
                    self.key[r.path] = self.NEW
                    self.disk.update({self.OLD: "" if free else "other", self.NEW: "disco-5"})
                    self.book = cb.Book(self.keeper(f"{self.dir}/{ino}-{free}"))
                    self.book.set_roots([r])
                    self.assertEqual((self.book.absent(), self.mine()), ({}, {self.NEW}))

    def test_a_folder_on_another_disk_than_its_own_keeps_what_it_had(self):
        r = self.top._replace(ino=300, fs="disco-5")
        self.book.set_roots([r])
        self.book.handover()
        self.remount(uuid="other", old="disco-5")
        self.book = cb.Book(self.keeper(self.path))
        with contextlib.redirect_stdout(None):
            self.book.set_roots([r])
        self.assertEqual(self.mine(), {self.OLD, self.NEW})

    def test_a_number_that_changed_hands_is_seen_until_its_keys_are_removed(self):
        self.book.set_roots([self.top])
        self.gone.add(self.top.path)
        self.disk[self.OLD] = "other"
        with mock.patch.object(self.book, "_put", side_effect=OSError(errno.ENOMEM, "no")), contextlib.suppress(OSError):
            self.book.set_roots([self.top])
        self.assertEqual(self.mine(), {self.OLD})
        self.book.set_roots([self.top])
        self.assertEqual(self.mine(), set())

    def test_outside_btrfs_that_inode_is_like_any_other(self):
        self.on = set()
        got = []
        for ino in (256, 300):
            r = self.top._replace(ino=ino, id=ino, path=f"/srv/{ino}")
            self.disk.clear()
            self.book.set_roots([r])
            self.key[r.path] = self.NEW
            self.disk[self.NEW] = "disco-5"
            self.again()
            got.append((self.book.absent(), self.book.moved(),
                        {k[1] for k, v in self.keys().items() if v == ino}, self.tree.call_count))
            self.key.clear()
        self.assertEqual(got[0], got[1])
        self.assertEqual((got[0][0], self.NEW in got[0][2]), ({}, True))


if __name__ == "__main__":
    unittest.main()

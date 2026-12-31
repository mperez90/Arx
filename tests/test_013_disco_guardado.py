"""0.1.3: a file noted down for later is recognised after the kernel gives its disk another number.

`st_dev` is handed out when a disk is mounted: the same file can have another one after a boot or a new mount. What Arx
keeps for later (baits, quarantined files, the logs it was reading, its own logs and key, the recovery versions) is
recognised by its file handle or, when it was noted without one, by what Arx itself left; another file that got the same
inode number is not it.
Runs with:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import hashlib  # noqa: E402
import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import actionlog, gate, gatesign, logchain, ransomcanary, ransomware, recovery, sameinode, \
    sensors  # noqa: E402
from arx.modules.response import quarantine  # noqa: E402

T0 = 1_800_000_000.0
H1, H2 = {"type": 1, "bytes": "0a000000b1b2b3b4"}, {"type": 1, "bytes": "0a000000c1c2c3c4"}
LINUX = sys.platform.startswith("linux")


def btrfs(root, ino=257, gen=77):
    """The handle btrfs gives to an inode of the subvolume `root`."""
    return {"type": 0x4d, "bytes": struct.pack("<QQI", ino, root, gen).hex()}


B1, B2 = btrfs(256), btrfs(300)     # the same file, in its subvolume and in a snapshot of it


class _Stat:
    def __init__(self, st):
        self._st = st
        self.st_dev = st.st_dev + 40

    def __getattr__(self, name):
        return getattr(self._st, name)

    def __getitem__(self, i):
        return self.st_dev if i == 2 else self._st[i]


@contextlib.contextmanager
def another_number():
    """Every disk, with another number."""
    real = {n: getattr(os, n) for n in ("stat", "lstat", "fstat")}
    with contextlib.ExitStack() as s:
        for n, f in real.items():
            s.enter_context(mock.patch.object(os, n, lambda *a, _f=f, **k: _Stat(_f(*a, **k))))
        yield


def handles(value):
    return mock.patch.object(sameinode, "handle", lambda *a, **k: value)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = os.path.join(self.d, "s")
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.state, "ARX_CONFIG_DIR": os.path.join(self.d, "c")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(self.state, mode=0o700)

    def file(self, name, data=b"hola\n", mode=0o644):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        return p


class TheSameFile(Base):
    def test_what_decides(self):
        st = os.stat(self.file("a"))
        dev, ino, yes, no = st.st_dev, st.st_ino, lambda: True, lambda: False
        for want, args in ((True, (dev, ino)), (False, (dev, ino + 1)), (False, (dev + 1, ino)), (False, (dev, None)),
                           (True, (dev + 1, ino, None, None, yes)), (False, (dev + 1, ino, None, None, no)),
                           (False, (dev, ino + 1, None, None, yes)),
                           (True, (dev + 1, ino, H1, lambda: H1, no)),
                           (False, (dev, ino, H1, lambda: H2, yes)),          # el inodo pasó a otro fichero
                           (True, (dev, ino, H1, lambda: None)), (False, (dev + 1, ino, H1, lambda: None)),
                           (True, (dev, ino, {**H1, "type": 0x81}, lambda: H2))):   # otro formato: no se sabe
            self.assertIs(sameinode.same(st, *args), want, args)

    @unittest.skipUnless(sys.platform.startswith("linux"), "name_to_handle_at")
    def test_a_handle_is_of_the_file_and_not_of_its_name(self):
        p = self.file("a")
        got = sameinode.handle(p)
        if got is None:
            self.skipTest("this file system gives none")
        with open(p, "rb") as f:
            self.assertEqual(sameinode.handle(f.fileno()), got)
        os.rename(p, p + "2")
        self.assertEqual(sameinode.handle(p + "2"), got)
        self.assertNotEqual(sameinode.handle(self.file("b")), got)

    def test_a_log_is_recognised_where_its_reading_stopped(self):
        p = self.file("x.log", b"uno\ndos\ntres\n")
        st = os.stat(p)
        cur = {"dev": st.st_dev + 1, "ino": st.st_ino, "off": 8}
        self.assertTrue(sameinode.same_log(p, st, cur))
        for bad in ({"off": 6}, {"off": 0}, {"off": 99}, {"ino": st.st_ino + 1}):
            self.assertFalse(sameinode.same_log(p, st, {**cur, **bad}), bad)


class AnotherSubvolume(Base):
    def test_only_the_subvolume_changes(self):
        self.assertIsNone(sameinode.verdict(B1, B2))
        self.assertIs(sameinode.verdict(B1, dict(B1)), True)
        for other in (btrfs(300, ino=258), btrfs(300, gen=78), {**B2, "type": 0x4e}, {**B2, "bytes": B2["bytes"] + "00"}):
            self.assertIsNot(sameinode.verdict(B1, other), True, other)
            self.assertFalse(sameinode.other_subvolume(B1, other), other)
        self.assertIs(sameinode.verdict(B1, btrfs(256, gen=78)), False)
        up = [{"type": 0x4f, "bytes": struct.pack("<QQIQIQ", 257, a, 77, d, 5, b).hex()}
              for a, b, d in ((256, 256, 9), (300, 301, 9), (300, 301, 10))]
        self.assertIsNone(sameinode.verdict(up[0], up[1]))
        self.assertIs(sameinode.verdict(up[0], up[2]), False)

    def test_what_arx_left_decides_and_without_it_the_number(self):
        st = os.stat(self.file("a"))
        for dev in (st.st_dev, st.st_dev + 1):
            for proof in (True, False):
                self.assertIs(sameinode.same(st, dev, st.st_ino, B1, lambda: B2, lambda p=proof: p), proof)
            self.assertIs(sameinode.same(st, dev, st.st_ino, B1, lambda: B2), dev == st.st_dev)
        self.assertFalse(sameinode.same(st, st.st_dev, st.st_ino + 1, B1, lambda: B2, lambda: True))


class Baits(Base):
    def setUp(self):
        super().setUp()
        self.path = self.file(".!cebo.docx", b"PK\x03\x04" + b"x" * 60)
        st = os.stat(self.path)
        self.item = {"path": self.path, "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size}
        self.now = (st.st_dev, st.st_ino)

    def marks(self, item):
        class Libc:
            def fanotify_mark(self, fd, flags, mask, dirfd, path):
                return 0
        w = ransomware.Watch([self.d])
        w.fd = 7
        g = gate.Gate.__new__(gate.Gate)
        g.libc, g.fd, g.canaries, g.canary_handles = Libc(), 9, set(), {}
        with mock.patch.object(ransomcanary, "load", lambda: [item]), \
                mock.patch.object(gate, "_file_handle", lambda *a: None), \
                mock.patch.object(gate.Gate, "_each", lambda s, p: contextlib.nullcontext(), create=True), \
                mock.patch.object(gate.Gate, "_step", lambda s, p: None, create=True):
            w.mark_canaries(Libc())
            g.mark_canaries()
        return w.canary_ids, g.canaries

    def test_one_noted_before_the_boot_is_marked_with_its_numbers_of_now(self):
        for item in ({**self.item, "dev": self.item["dev"] + 1}, self.item):
            with self.subTest(item["dev"]):
                self.assertTrue(ransomcanary._intact(item))
                self.assertEqual(self.marks(item), ({self.now}, {self.now}))
        with handles(H1):
            self.assertEqual(self.marks({**self.item, "dev": self.item["dev"] + 1, "handle": H1}),
                             ({self.now}, {self.now}))

    def test_another_file_in_its_place_is_not(self):
        old = {**self.item, "dev": self.item["dev"] + 1}
        with handles(H2):
            self.assertFalse(ransomcanary._intact({**self.item, "handle": H1}))
            self.assertEqual(self.marks({**self.item, "handle": H1}), (set(), set()))
        for item in ({**old, "ino": old["ino"] + 1}, {**old, "size": old["size"] + 1}):
            self.assertFalse(ransomcanary._intact(item))
            self.assertEqual(self.marks(item), (set(), set()))
        os.chmod(self.path, 0o666)
        self.assertEqual(self.marks(old), (set(), set()))

    def test_its_new_number_is_kept_once(self):
        item = {**self.item, "dev": self.item["dev"] + 1}
        with handles(H1):
            self.assertTrue(ransomcanary._renumber(item))
            self.assertEqual((item["dev"], item["handle"]), (self.item["dev"], H1))
            self.assertFalse(ransomcanary._renumber(item))

    def test_one_in_another_subvolume_is_adopted_by_its_content(self):
        with open(self.path, "rb") as f:
            good = hashlib.sha256(f.read()).hexdigest()
        for sha, mine in ((good, True), ("0" * 64, False), (None, False)):
            for dev in (self.item["dev"], self.item["dev"] + 1):
                item = {**self.item, "dev": dev, "handle": B1, "sha256": sha}
                with self.subTest(mine=mine, dev=dev), handles(B2):
                    self.assertFalse(ransomcanary._intact(item))       # its content is not read when it is only asked about
                    self.assertIs(ransomcanary._adopt(item), mine)
                    self.assertIs(ransomcanary._intact(item), mine)
                    self.assertEqual(item["handle"], B2 if mine else B1)
                    self.assertFalse(ransomcanary._adopt(item))
        with handles(H2):
            self.assertFalse(ransomcanary._adopt({**self.item, "handle": H1, "sha256": good}))


class Quarantine(Base):
    def setUp(self):
        super().setUp()
        self.dest = os.path.join(self.d, "programa")

    def moved(self, **more):
        q = os.path.join(self.d, "q")
        os.makedirs(q, mode=0o700, exist_ok=True)
        p = os.path.join(q, "abc.bin")
        if os.path.lexists(p):
            os.unlink(p)
        with open(p, "wb") as f:
            f.write(b"datos")
        os.chmod(p, 0)
        st = os.stat(p)
        return p, {"moved_to": p, "move": "rename", "dev": st.st_dev + 1, "ino": st.st_ino, "size": 5, "mode": 0o755,
                   "uid": st.st_uid, "gid": st.st_gid, **more}

    def test_what_was_moved_comes_back_after_a_boot(self):
        for more, live in (({}, None), ({"handle": H1}, H1)):
            with self.subTest(more), handles(live):
                _p, meta = self.moved(**more)
                self.assertIsNone(quarantine._move_back(self.dest, meta))
                self.assertEqual(os.stat(self.dest).st_mode & 0o777, 0o755)
                os.unlink(self.dest)

    def test_another_file_there_does_not(self):
        p, meta = self.moved()
        for name, bad in (("size", 6), ("ino", meta["ino"] + 1)):
            self.assertIsNotNone(quarantine._move_back(self.dest, {**meta, name: bad}), name)
        with handles(H2), mock.patch.object(quarantine, "_relink_by_handle", lambda *a: None):
            self.assertIsNotNone(quarantine._move_back(self.dest, {**meta, "dev": meta["dev"] - 1, "handle": H1}))
        os.chmod(p, 0o644)                                   # no como Arx lo dejó
        self.assertIsNotNone(quarantine._move_back(self.dest, meta))
        os.chmod(p, 0)
        os.chmod(os.path.dirname(p), 0o777)                  # ni su carpeta
        self.assertIsNotNone(quarantine._move_back(self.dest, meta))
        self.assertFalse(os.path.lexists(self.dest))

    def shut(self, name="programa", **more):
        p = self.file(name, b"datos", 0)
        st = os.stat(p)
        return p, {"dev": st.st_dev + 1, "ino": st.st_ino, "size": 5, "mode": 0o755, "uid": st.st_uid, "gid": st.st_gid,
                   "sha256": hashlib.sha256(b"datos").hexdigest(), **more}

    def test_a_shut_file_gets_its_mode_back_after_a_boot(self):
        p, meta = self.shut()
        with mock.patch.object(quarantine, "_content_is", lambda *a: True):
            self.assertIsNone(quarantine._unneutralize(p, meta))
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o755)
        p, meta = self.shut(handle=H1)
        with handles(H1):
            self.assertIsNone(quarantine._unneutralize(p, meta))
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o755)

    def test_with_the_name_its_reader_ignores_and_with_another_of_its_names(self):
        hidden, meta = self.shut(".programa.arx")
        with handles(H1):
            self.assertIsNone(quarantine._unneutralize(self.dest, {**meta, "renamed_to": hidden, "handle": H1}))
            self.assertEqual(os.stat(self.dest).st_mode & 0o777, 0o755)
            os.unlink(self.dest)
            other, meta = self.shut("otro")
            self.assertIsNone(quarantine._unneutralize(self.dest, {**meta, "unlinked": True, "handle": H1,
                                                                   "other_names": [self.d + "/no", other]}))
        self.assertEqual(os.stat(self.dest).st_ino, meta["ino"])

    def test_another_file_keeps_its_mode(self):
        p, meta = self.shut()
        self.assertIsNotNone(quarantine._unneutralize(p, {**meta, "sha256": None}))      # sin hash entero: no se sabe
        with mock.patch.object(quarantine, "_content_is", lambda *a: False):
            self.assertIsNotNone(quarantine._unneutralize(p, meta))
        with handles(H2), mock.patch.object(quarantine, "_content_is", lambda *a: True):
            self.assertIsNotNone(quarantine._unneutralize(p, {**meta, "dev": meta["dev"] - 1, "handle": H1}))
        self.assertEqual(os.stat(p).st_mode & 0o777, 0)
        os.chmod(p, 0o600)
        with mock.patch.object(quarantine, "_content_is", lambda *a: True):
            self.assertIsNotNone(quarantine._unneutralize(p, meta))                       # su modo no es el que puso Arx
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_the_content_is_read_from_that_file(self):
        p = self.file("a", b"datos")
        fd = os.open(self.d, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        st, other = os.stat(p), os.stat(self.file("b", b"datos"))
        good = hashlib.sha256(b"datos").hexdigest()
        self.assertTrue(quarantine._content_is(fd, "a", st, good))
        for args in ((st, "0" * 64), (st, None), (other, good)):
            self.assertFalse(quarantine._content_is(fd, "a", *args))

    def reads(self):
        """What is shut can be read, as by root."""
        real = os.open

        def op(path, flags, *a, dir_fd=None, **k):
            try:
                return real(path, flags, *a, dir_fd=dir_fd, **k)
            except PermissionError:
                os.chmod(path, 0o400, dir_fd=dir_fd)
                try:
                    return real(path, flags, *a, dir_fd=dir_fd, **k)
                finally:
                    os.chmod(path, 0, dir_fd=dir_fd)
        return mock.patch.object(os, "open", op)

    def test_in_another_subvolume_its_content_decides(self):
        good, bad = hashlib.sha256(b"datos").hexdigest(), "0" * 64
        for noted, mine in (({"sha256": good}, True), ({"sha256": bad}, False), ({"sha256": None, "head_sha256": good}, True),
                            ({"sha256": None, "head_sha256": bad}, False)):
            for more in ({"handle": B1}, {}):
                with self.subTest(noted, more=more), self.reads(), handles(B2 if more else None):
                    _p, meta = self.moved(**more, **noted)
                    if more:
                        meta["dev"] -= 1                             # the same number is not enough
                    got = quarantine._move_back(self.dest, meta)
                    self.assertEqual((got is None, os.path.lexists(self.dest)), (mine, mine), got)
                    if mine:
                        os.unlink(self.dest)
                    else:
                        self.assertIn("ya no está", got)
        p, meta = self.shut(handle=B1)
        meta["dev"] -= 1
        with self.reads(), handles(B2):
            self.assertIn("ya no es", quarantine._unneutralize(p, {**meta, "sha256": bad}))
            self.assertEqual(os.stat(p).st_mode & 0o777, 0)
            self.assertIsNone(quarantine._unneutralize(p, meta))

    def test_the_copy_without_cost_too(self):
        for sha, mine in ((hashlib.sha256(b"datos").hexdigest(), True), ("0" * 64, False)):
            with self.subTest(mine), self.reads(), handles(B2):
                p, meta = self.moved(move="reflink", sha256=sha, copy_handle=B1)
                meta.update(copy_dev=meta["dev"] - 1, copy_ino=meta["ino"], ino=1)
                self.assertIs(quarantine._move_back(self.dest, meta) is None, mine)
                self.assertIs(os.path.lexists(self.dest), mine)
                self.assertIs(os.path.lexists(p), not mine)
                if mine:
                    os.unlink(self.dest)

    def test_the_beginning_of_a_file(self):
        self.file("a", b"datos y mas")
        fd = os.open(self.d, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        st, digest = os.stat(os.path.join(self.d, "a")), hashlib.sha256(b"datos").hexdigest()
        self.assertTrue(quarantine._content_is(fd, "a", st, digest, 5))
        self.assertFalse(quarantine._content_is(fd, "a", st, digest, 6))
        self.assertFalse(quarantine._content_is(fd, "a", st, digest))

    def test_when_it_cannot_be_known_it_says_so(self):
        p, meta = self.shut(sha256=None)
        said = quarantine._unneutralize(p, meta)
        self.assertIn("no puede asegurar", said)
        self.assertIn("0755", said)
        self.assertIn("ya no es", quarantine._unneutralize(p, {**meta, "ino": meta["ino"] + 1}))
        with handles(H2):
            self.assertIn("ya no es", quarantine._unneutralize(p, {**meta, "handle": H1}))
        self.assertEqual(os.stat(p).st_mode & 0o777, 0)
        p, meta = self.moved()
        os.chmod(p, 0o600)
        os.unlink(self.dest)
        self.assertIn("no puede asegurar", quarantine._move_back(self.dest, meta))
        self.assertIn("ya no está", quarantine._move_back(self.dest, {**meta, "ino": meta["ino"] + 1}))
        self.assertTrue(os.path.lexists(p))

    def test_what_an_earlier_release_set_aside_gets_its_handle_while_it_can_be_told(self):
        from arx import config
        from arx.modules import fsworker
        from arx.modules.response import vault
        moved, m = self.moved(moved=True)
        shut, s = self.shut("en-su-sitio", neutralized=True)
        named, r = self.shut(".otro.arx", neutralized=True)
        clone = self.file("q/copia", b"datos", 0)
        c = os.stat(clone)
        over = self.file("tapado", b"datos")
        o = os.stat(over)
        here = {"quarantined_from": shut}
        entries = {
            "a": {**m, "dev": m["dev"] - 1}, "b": {**s, **here, "dev": s["dev"] - 1},
            "c": {**r, "dev": r["dev"] - 1, "quarantined_from": self.d + "/no", "renamed_to": named},
            "d": {**m, "move": "reflink", "moved_to": clone, "copy_dev": c.st_dev, "copy_ino": c.st_ino},
            "e": {"overmounted": True, "quarantined_from": over, "dev": o.st_dev, "ino": o.st_ino, "size": 5,
                  "uid": o.st_uid, "gid": o.st_gid},
            "otro-numero": {**s, **here}, "otro-inodo": {**s, **here, "dev": s["dev"] - 1, "ino": s["ino"] + 1},
            "otro-tamano": {**s, **here, "dev": s["dev"] - 1, "size": 6},
            "ya": {**s, **here, "dev": s["dev"] - 1, "handle": H2}, "copia": {"quarantined_from": shut, "sha256": "x"}}
        os.makedirs(os.path.dirname(vault._vault_manifest_path()), mode=0o700, exist_ok=True)
        config.write_json(vault._vault_manifest_path(), entries)
        with handles(H1), mock.patch.object(fsworker, "handle", lambda path: H1):
            self.assertEqual(quarantine.note_vault_handles(), 4)      # the covered one, when it is covered again
            got = config.read_json(vault._vault_manifest_path(), {})
            with mock.patch.object(config, "write_json", side_effect=AssertionError):
                self.assertEqual(quarantine.note_vault_handles(), 0)
        for q, key in (("a", "handle"), ("b", "handle"), ("c", "handle"), ("d", "copy_handle")):
            self.assertEqual(got.pop(q), {**entries.pop(q), key: H1}, q)
        self.assertEqual(got, entries)

    def vault(self, entries):
        from arx import config
        from arx.modules.response import vault
        path = vault._vault_manifest_path()
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        config.write_json(path, entries)
        return lambda: config.read_json(path, {})

    def test_a_file_on_the_network_is_not_touched_to_note_its_handle(self):
        from arx.modules import fsworker, fusefence
        shut, s = self.shut("en-red", neutralized=True)
        read = self.vault({"a": {**s, "dev": s["dev"] - 1, "quarantined_from": shut}})
        top = {"point": "/", "fstype": "ext4"}
        looked = []
        real = quarantine._pinned
        with handles(H1), mock.patch.object(quarantine, "_pinned", lambda path: looked.append(path) or real(path)), \
                mock.patch.object(fsworker, "stat", side_effect=lambda path, follow=True: looked.append(path)):
            for over in ([{"point": self.d, "fstype": "nfs4"}], [{"point": self.d, "fstype": "cifs"}],
                         [{"point": self.d, "fstype": "autofs"}],
                         [{"point": os.path.dirname(self.d), "fstype": "nfs"}, {"point": self.d, "fstype": "ext4"}]):
                with mock.patch.object(fusefence, "mounts", lambda: (top, *over)):
                    self.assertEqual((quarantine.note_vault_handles(), looked), (0, []), over)
            with mock.patch.object(fusefence, "mounts", lambda: (top,)):       # one that does not answer: it is not opened
                self.assertEqual((quarantine.note_vault_handles(), looked), (0, [shut]))
        stacked = (top, {"point": self.d, "fstype": "autofs"}, {"point": self.d, "fstype": "ext4"})
        with handles(H1), mock.patch.object(fusefence, "mounts", lambda: stacked):
            self.assertEqual(quarantine.note_vault_handles(), 1)
        self.assertEqual(read()["a"]["handle"], H1)

    def test_what_is_given_back_meanwhile_is_not_noted_again(self):
        shut, s = self.shut("vuelve", neutralized=True)
        kept, k = self.shut("sigue", neutralized=True)
        entries = {"a": {**s, "dev": s["dev"] - 1, "quarantined_from": shut},
                   "b": {**k, "dev": k["dev"] - 1, "quarantined_from": kept}}
        read = self.vault(entries)

        def handle(*a, **k):
            self.vault({"b": entries["b"], "c": {"sha256": "x"}})
            return H1
        with mock.patch.object(sameinode, "handle", handle):
            self.assertEqual(quarantine.note_vault_handles(), 1)
        self.assertEqual(read(), {"b": {**entries["b"], "handle": H1}, "c": {"sha256": "x"}})

    def test_a_covered_file_gets_its_handle_before_it_is_covered_again(self):
        from arx.modules import fsworker
        p = self.file("tapado", b"datos")
        st = os.stat(p)
        meta = {"overmounted": True, "quarantined_from": p, "dev": st.st_dev, "ino": st.st_ino, "size": 5, "mode": 0o644,
                "uid": st.st_uid, "gid": st.st_gid}
        read, order = self.vault({"a": meta}), []
        with mock.patch.object(fsworker, "handle", lambda path: order.append("handle") or H1), \
                mock.patch.object(quarantine, "_overmount", lambda path, st: order.append("cover") or True):
            self.assertEqual((quarantine.reapply_overmounts(), order), (1, ["handle", "cover"]))
        self.assertEqual(read(), {"a": {**meta, "handle": H1}})

    def test_a_slow_disk_does_not_hold_the_start(self):
        from arx.modules import guard
        go, noted, order = threading.Event(), threading.Event(), []
        self.addCleanup(go.set)

        def note():
            go.wait(30)
            noted.set()
        with mock.patch.object(guard.response, "note_vault_handles", note), \
                mock.patch.object(guard.response, "reapply_overmounts", lambda: order.append("cover")):
            guard._vault_start()
            self.assertEqual((order, noted.is_set()), (["cover"], False))
            go.set()
            self.assertTrue(noted.wait(30))

    @unittest.skipUnless(LINUX and hasattr(os, "geteuid") and os.geteuid() == 0, "necesita root en Linux")
    def test_a_file_gets_its_name_back_by_its_handle(self):
        p = self.file("con-dos", b"datos")
        fh, ino = sameinode.handle(p), os.stat(p).st_ino
        if fh is None:
            self.skipTest("este sistema de ficheros no da identificadores")
        os.link(p, p + "-2")
        os.unlink(p)
        fd = os.open(self.d, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.assertIsNone(quarantine._relink_by_handle(fd, "con-dos", fh, ino + 1))
        self.assertIsNone(quarantine._relink_by_handle(fd, "con-dos", {**fh, "bytes": "ff" * (len(fh["bytes"]) // 2)}, ino))
        self.assertFalse(os.path.lexists(p))
        st = os.stat(p + "-2")
        self.assertEqual(quarantine._relink_by_handle(fd, "con-dos", fh, ino), (st.st_dev, ino))
        self.assertEqual(os.stat(p).st_ino, ino)
        os.unlink(p)
        os.unlink(p + "-2")
        self.assertIsNone(quarantine._relink_by_handle(fd, "con-dos", fh, ino))
        self.assertFalse(os.path.lexists(p))

    def test_a_covered_file_is_covered_again_and_another_is_said(self):
        from arx.modules import fsworker, fusefence
        from arx.modules.response import _base, vault
        p = self.file("tapado", b"datos")
        st = os.stat(p)
        meta = {"overmounted": True, "quarantined_from": p, "dev": st.st_dev + 1, "ino": st.st_ino, "size": 5, "mode": 0o644, "uid": st.st_uid,
                "gid": st.st_gid, "head_sha256": hashlib.sha256(b"datos").hexdigest()}
        now = {"mode": st.st_mode, "ino": st.st_ino, "dev": st.st_dev, "nlink": 1, "uid": st.st_uid, "gid": st.st_gid,
               "size": 5}
        os_stat = os.stat_result((st.st_mode, st.st_ino, st.st_dev, 1, st.st_uid, st.st_gid, 5, 0, 0, 0))
        with mock.patch.object(fsworker, "handle", lambda path: None), \
                mock.patch.object(fsworker, "read", lambda *a, **k: ({"st": now}, b"datos")):
            self.assertTrue(quarantine._covered_is(p, os_stat, meta))
            for name, bad in (("mode", 0o755), ("uid", st.st_uid + 1), ("size", 6), ("head_sha256", "0" * 64),
                              ("head_sha256", None), ("ino", st.st_ino + 1)):
                self.assertFalse(quarantine._covered_is(p, os_stat, {**meta, name: bad}), name)
            said, covered = [], []
            with mock.patch.object(quarantine.config, "read_json", lambda path, d=None: {"a": entry[0]}), \
                    mock.patch.object(vault, "_vault_manifest_path", lambda: Path(self.d) / "m"), \
                    mock.patch.object(fusefence, "mount_for", lambda x: None), \
                    mock.patch.object(fsworker, "stat", lambda *a, **k: now), \
                    mock.patch.object(_base, "record", said.append), \
                    mock.patch.object(quarantine, "_overmount", lambda path, st: covered.append(path) or True):
                entry = [meta]
                self.assertEqual((quarantine.reapply_overmounts(), said, covered), (1, [], [p]))
                entry[0] = {**meta, "ino": st.st_ino + 1}
                self.assertEqual((quarantine.reapply_overmounts(), len(said), covered), (0, 1, [p]))
                self.assertIn("ya no es el mismo", said[0]["result"])
                entry[0] = {**meta, "head_sha256": None}
                self.assertEqual((quarantine.reapply_overmounts(), len(said), covered), (0, 2, [p]))
                self.assertIn("no puede asegurar", said[1]["result"])


class Readers(Base):
    def test_the_package_log_goes_on_where_it_was(self):
        p = self.file("dpkg.log", b"uno\n")
        for h in (None, H1):
            with self.subTest(h), handles(h):
                _lines, cur = actionlog._tail(p, None)
                with open(p, "ab") as f:
                    f.write(b"dos\n")
                with another_number():
                    lines, cur = actionlog._tail(p, cur)
                    self.assertEqual(lines, ["dos"])
                    self.assertEqual(actionlog._tail(p, cur)[0], [])

    def test_the_rest_of_the_rotated_one_first(self):
        p = self.file("dpkg.log", b"uno\n")
        cur = actionlog._tail(p, None)[1]
        with open(p, "ab") as f:
            f.write(b"dos\n")
        os.rename(p, p + ".1")
        self.file("dpkg.log", b"tres\n")
        with another_number():
            self.assertEqual(actionlog._tail(p, cur)[0], ["dos", "tres"])

    def test_another_log_with_its_inode_is_read_whole(self):
        p = self.file("dpkg.log", b"uno\ndos\n")
        with handles(H1):
            cur = actionlog._tail(p, None)[1]
        with handles(H2):
            self.assertEqual(actionlog._tail(p, cur)[0], ["uno", "dos"])

    def test_a_log_in_another_subvolume(self):
        p = self.file("dpkg.log", b"uno\n")
        with handles(B1):
            cur = actionlog._tail(p, None)[1]
        with open(p, "ab") as f:
            f.write(b"dos\n")
        old = {k: v for k, v in cur.items() if k != "tail"}
        with handles(B2):
            for at in (cur, {**cur, "dev": cur["dev"] + 1}, old):
                self.assertEqual(actionlog._tail(p, at)[0], ["dos"])
            with open(p, "wb") as f:                          # as long and with its lines in the same place, but another
                f.write(b"UNO\nDOS\n")
            self.assertEqual(actionlog._tail(p, cur)[0], ["UNO", "DOS"])
        with handles(None), another_number():
            self.assertEqual(actionlog._tail(p, {k: v for k, v in cur.items() if k != "handle"})[0], ["UNO", "DOS"])

    def test_the_audit_log_in_another_subvolume(self):
        read, at = self.audit(B2, B1)
        self.assertEqual(read, [at])
        os.unlink(Path(self.state) / sensors.AUDIT_TAIL_STATE)
        self.assertEqual(self.audit(B2, B1, start="type=OTHER")[0], [0])

    def test_the_last_that_was_read(self):
        data = bytes(range(256)) * 3
        p = self.file("largo", data)
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertEqual(sameinode.tail(p, 700), sameinode.brief(data[:700]))
        self.assertEqual(sameinode.tail(fd, 10), sameinode.brief(sameinode.before(fd, 4) + data[4:10]))
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
        self.assertEqual([sameinode.tail(p, n) for n in (0, 5000)], [None, None])
        self.assertIsNone(sameinode.tail(p + "-no", 10))

    def audit(self, live, kept=None, start=None):
        p = os.path.join(self.d, "audit.log")
        line = "type=USER_LOGIN msg=audit(%d.000:%d): pid=1 uid=0 res=success\n"
        with open(p, "w") as f:
            f.write(line % (T0, 1))
        with handles(kept):
            self.assertIs(sensors._audit_read(p, T0), False)
        at = os.path.getsize(p)
        with open(p, "r+" if start else "a") as f:
            f.write(start or "")
            f.seek(0, 2)
            f.write(line % (T0 + 1, 2))
        read = []
        real = open

        class Spy:
            def __init__(self, f):
                self.f = f

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.f.close()

            def seek(self, n):
                read.append(n)
                return self.f.seek(n)

            def __getattr__(self, n):
                return getattr(self.f, n)
        with handles(live), mock.patch.object(sensors, "open", lambda *a, **k: Spy(real(*a, **k)), create=True), \
                (another_number() if live == kept else contextlib.nullcontext()):
            sensors._audit_read(p, T0 + 9999)
        self.assertEqual(json.loads((Path(self.state) / sensors.AUDIT_TAIL_STATE).read_text())["off"], os.path.getsize(p))
        return read, at

    def test_the_audit_log_is_not_read_again_after_a_boot(self):
        for h in (None, H1):
            with self.subTest(h):
                read, at = self.audit(h, h)
                self.assertEqual(read, [at])
                os.unlink(Path(self.state) / sensors.AUDIT_TAIL_STATE)

    def test_another_audit_log_with_its_inode_is(self):
        self.assertEqual(self.audit(H2, H1)[0], [0])


class OwnLogs(Base):
    def setUp(self):
        super().setUp()
        gate_of_this_machine = mock.patch.object(gatesign, "_HELD", [False])     # one may be installed here
        gate_of_this_machine.start()
        self.addCleanup(gate_of_this_machine.stop)

    def test_the_action_log_is_not_said_to_be_replaced(self):
        def one(t):
            return actionlog.action("command", actionlog.who_session(1000, 3), {"command": "ls"}, t, actionlog.STRONG, [])
        actionlog.append([one(T0)], now=T0)
        with another_number():
            self.assertTrue(actionlog._matches_live(actionlog.load_chain()))
            actionlog.append([one(T0 + 1)], now=T0 + 1)
            self.assertEqual(actionlog.take_tamper(), [])
        live = actionlog.live_path()
        data = live.read_bytes()
        keep = open(live, "rb")                                # su inodo, ocupado
        self.addCleanup(keep.close)
        os.unlink(live)
        live.write_bytes(data)
        actionlog.append([one(T0 + 2)], now=T0 + 2)
        self.assertTrue(actionlog.take_tamper())

    def test_the_incident_log_neither(self):
        log = Path(self.state) / "incidents.jsonl"
        logchain.append(log, {"kind": "incident", "sev": "low"}, now=T0)
        with another_number():
            logchain.append(log, {"kind": "incident", "sev": "low"}, now=T0 + 1)
        rows = [json.loads(x) for x in log.read_bytes().splitlines()]
        self.assertEqual([r["kind"] for r in rows], ["incident"] * 2)
        data = log.read_bytes()
        keep = open(log, "rb")
        self.addCleanup(keep.close)
        os.unlink(log)
        log.write_bytes(data)
        logchain.append(log, {"kind": "incident", "sev": "low"}, now=T0 + 2)
        self.assertGreater(len(log.read_bytes().splitlines()), 3)     # lo dice

    def test_a_rotation_cut_by_a_boot_is_finished(self):
        log = self.file("s/incidents.jsonl", b"{}\n")
        st = os.stat(log)
        rot = {"seq": 7, "head": "h", "size": 3, "ino": st.st_ino, "dev": st.st_dev + 1, "file": "incidents-a.jsonl.gz"}
        with mock.patch.object(logchain, "_save_quietly", lambda s: None):
            done = logchain._finish_rotation({"seq": 6, "rotating": rot}, st, Path(log))
            self.assertEqual((done["seq"], done["dev"], done["ino"]), (7, st.st_dev, st.st_ino))
            left = logchain._finish_rotation({"seq": 6, "rotating": {**rot, "ino": st.st_ino + 1}}, st, Path(log))
        self.assertEqual(left["seq"], 6)


class TheLogKey(Base):
    def setUp(self):
        super().setUp()
        self.key = self.file("s/" + gatesign.LOG_FILES[0], b"{}")
        self.saves = []
        self.signer = gatesign.Signer.__new__(gatesign.Signer)
        self.signer.keeper = mock.Mock(_auth_recheck=None, _persist_auth=lambda: self.saves.append(1))
        self.signer.waiting_for_set = lambda: False
        st = os.stat(self.key)
        self.lc = [st.st_dev, st.st_ino]

    def wanted(self, live, **keys):
        self.signer.keeper.auth = {"keys": {"held": True, **keys}}
        with handles(live):
            return self.signer.lc_rekey_wanted()

    def test_it_is_the_same_after_a_boot(self):
        self.assertFalse(self.wanted(H1, lc=[self.lc[0] + 1, self.lc[1]], lcg=H1))
        self.assertEqual(self.signer.keeper.auth["keys"], {"held": True, "lc": self.lc, "lcg": H1})   # both, as they are now
        with handles(H1):
            self.assertFalse(self.signer.lc_rekey_wanted())
        self.assertEqual(self.saves, [1])

    def test_in_another_subvolume_its_number_decides(self):
        self.assertFalse(self.wanted(B2, lc=self.lc, lcg=B1))
        self.assertEqual(self.signer.keeper.auth["keys"]["lcg"], B2)
        self.assertTrue(self.wanted(B2, lc=[self.lc[0] + 1, self.lc[1]], lcg=B1))

    def test_one_kept_without_its_handle_gets_it_once(self):
        self.assertFalse(self.wanted(H1, lc=self.lc))
        self.assertEqual(self.signer.keeper.auth["keys"]["lcg"], H1)
        with handles(H1):
            self.assertFalse(self.signer.lc_rekey_wanted())
        self.assertEqual(self.saves, [1])
        self.assertFalse(self.wanted(None, lc=self.lc))

    def test_another_one_is_replaced(self):
        for live, keys in ((H2, {"lc": self.lc, "lcg": H1}), (H1, {"lc": [self.lc[0], self.lc[1] + 1], "lcg": H1}),
                           (None, {"lc": [self.lc[0] + 1, self.lc[1]]}), (H1, {}), (H1, {"lc": "x"}), (H1, {"lc": [1]})):
            self.assertTrue(self.wanted(live, **keys), keys)


class TheRecoveryVersions(Base):
    def test_xfs_is_known_by_its_uuid(self):
        b = {"root": self.d, "kind": "copies", "source": "/dev/sdb1", "fstype": "xfs"}
        uuid = bytes(range(1, 17))

        def ioctl(fd, nr, buf):
            self.assertEqual((nr, len(buf)), (recovery.XFS_IOC_FSGEOMETRY_V1, 112))
            buf[64:80] = uuid
            return 0
        with mock.patch.object(recovery.fcntl, "ioctl", ioctl):
            was = recovery.fs_id(b)
            self.assertEqual(was, f"copies|/dev/sdb1|{os.stat(self.d).st_dev}")     # as an earlier release writes it
            noted = [recovery._fs_uuid(b), was]
            self.assertEqual(noted[0], uuid.hex())
            with another_number():
                self.assertTrue(recovery._same_fs(was, {**b, "source": "/dev/sdc1"}, noted))
                self.assertFalse(recovery._same_fs(was, {**b, "kind": "lvm-thin"}, noted))
                self.assertFalse(recovery._same_fs(was, {**b, "fstype": "ext4"}, noted))
                self.assertFalse(recovery._same_fs(was, b, [noted[0], "copies|/dev/sdb1|7"]))   # noted with another `fs`
            uuid = bytes(16 * [7])
            self.assertFalse(recovery._same_fs(was, b, noted))

    def test_a_uuid_that_cannot_be_read_this_time(self):
        b = {"root": self.d, "kind": "copies", "source": "/dev/sdb1", "fstype": "xfs"}
        was = recovery.fs_id(b)
        noted = ["ab" * 16, was]
        with mock.patch.object(recovery.fcntl, "ioctl", side_effect=OSError(errno.EIO, "x")):
            self.assertIsNone(recovery._fs_uuid(b))
            self.assertIs(recovery._same_fs(was, b, noted), True)
            with another_number():
                self.assertIsNone(recovery._same_fs(was, b, noted))
        with mock.patch.object(recovery.fcntl, "ioctl", side_effect=OSError(errno.ENOTTY, "x")):
            self.assertEqual(recovery._fs_uuid(b), "")
        gone = {**b, "root": self.d + "/no"}
        self.assertIsNone(recovery._same_fs(was, gone))
        self.assertIs(recovery._same_fs(None, gone), False)

    def test_one_that_no_longer_gives_its_uuid_goes_by_its_number(self):
        b = {"root": self.d, "kind": "copies", "source": "/dev/sdb1", "fstype": "xfs"}
        was = recovery.fs_id(b)
        noted = ["ab" * 16, was]
        for ioctl in (mock.Mock(side_effect=OSError(errno.ENOTTY, "x")), lambda fd, nr, buf: 0):       # and all zeros
            with mock.patch.object(recovery.fcntl, "ioctl", ioctl):
                self.assertIs(recovery._same_fs(was, b, noted), True)
                with another_number():
                    self.assertIs(recovery._same_fs(was, b, noted), False)
                    self.assertIs(recovery._same_fs(was, {**b, "source": "/dev/mapper/vg-d"}, noted), False)
                on = {**b, "source": "/dev/mapper/vg-d"}
                self.assertIs(recovery._same_fs("copies|/dev/mapper/vg-d|7", on, [noted[0], "copies|/dev/mapper/vg-d|7"]), True)

    @contextlib.contextmanager
    def volume(self):
        """A data root on an xfs: (root, its uuid, the error it gives now, a turn of the recovery at that time)."""
        root = os.path.join(self.d, "datos")
        os.makedirs(root)
        self.file("datos/a")
        uuid, fails = [bytes(range(1, 17))], []

        def ioctl(fd, nr, buf):
            if not isinstance(buf, bytearray):                # a copy that shares its blocks: not here
                raise OSError(errno.EOPNOTSUPP, "x")
            if fails:
                raise OSError(fails[0], "x")
            buf[64:80] = uuid[0]
            return 0
        table = [{"mount": "/", "fstype": "ext4", "source": "/dev/sda1"},
                 {"mount": root, "fstype": "xfs", "source": "/dev/sdb1"}]
        cfg = {"recovery": {"enabled": True}}

        def turn(at):
            self.said = recovery.tick([root], cfg, now=at)
            return recovery._load()["roots"][root]
        with mock.patch.object(recovery.fcntl, "ioctl", ioctl), mock.patch.object(recovery, "mounts", lambda: table), \
                mock.patch.object(recovery, "mount_of", lambda path, t: table[1]), \
                mock.patch.object(recovery, "_backends", {}):
            yield root, uuid, fails, turn

    def test_what_is_noted_waits_until_the_volume_can_be_read(self):
        with self.volume() as (_root, uuid, fails, turn):
            first = turn(T0)
            self.assertEqual(first["fs_uuid"], [uuid[0].hex(), first["fs"]])
            self.assertNotIn("=", first["fs"])
            self.assertEqual(len(first["versions"]), 1, first.get("error"))
            with another_number():
                fails.append(errno.EIO)
                r = turn(T0 + 10)
                self.assertEqual([r[k] for k in ("versions", "fs", "fs_uuid")],
                                 [first[k] for k in ("versions", "fs", "fs_uuid")])
                self.assertIn("no se pudo identificar", r["error"])
                fails.clear()
                r = turn(T0 + 20)
                self.assertEqual([v["name"] for v in r["versions"]], [v["name"] for v in first["versions"]])
                self.assertNotEqual(r["fs"], first["fs"])
                self.assertEqual((r["fs_uuid"], r["error"]), ([uuid[0].hex(), r["fs"]], None))

    def test_a_kernel_that_gives_no_uuid_forgets_nothing(self):
        with self.volume() as (_root, _uuid, fails, turn):
            first = turn(T0)
            fails.append(errno.ENOTTY)
            r = turn(T0 + 10)
            self.assertEqual([m for m in self.said if "|moved|" in m["fp_key"]], [])
            self.assertEqual([r[k] for k in ("versions", "fs", "fs_uuid")], [first[k] for k in ("versions", "fs", "fs_uuid")])
            fails.clear()
            with another_number():                             # it gives it again, after a boot
                r = turn(T0 + 20)
            self.assertEqual([v["name"] for v in r["versions"]], [v["name"] for v in first["versions"]])

    def test_a_day_without_knowing_the_volume_is_said_once(self):
        def said(at):
            turn(at)
            return [m["detail"] for m in self.said if "|unread|" in m["fp_key"]]
        with self.volume() as (root, _uuid, fails, turn):
            turn(T0)
            with another_number():
                fails.append(errno.EIO)
                self.assertEqual([said(T0 + 10 + h * 3600) for h in (0, 12, 23)], [[]] * 3)
                self.assertEqual(said(T0 + 10 + 86400), [f"Arx lleva un día sin poder identificar el volumen de {root}, así que "
                                                         "no está haciendo versiones de recuperación de él"])
                self.assertEqual([said(T0 + d * 86400) for d in (2, 3, 30)], [[]] * 3)
                fails.clear()
                self.assertEqual(said(T0 + 31 * 86400), [])
                self.assertFalse({"unread", "unread_said"} & set(recovery._load()["roots"][root]))
            fails.append(errno.EIO)                            # and later on, another time: its own day
            self.assertEqual([len(said(T0 + d * 86400)) for d in (40, 40.5, 41, 42)], [0, 0, 1, 0])

    def test_recover_says_that_the_volume_was_not_identified(self):
        kept = os.path.join(self.d, "apartado")               # root makes its own; the tests may not run as root
        os.makedirs(kept)
        with self.volume() as (root, _uuid, fails, turn), mock.patch.object(recovery, "evidence_dir", lambda *a: kept):
            turn(T0)
            os.unlink(os.path.join(root, "a"))
            target = {"path": os.path.join(root, "a"), "since": T0 + 4000}
            with another_number():
                fails.append(errno.EIO)
                res = recovery.recover("ab" * 8, target, None, [root])
                text = recovery.summary_text(res)
                self.assertEqual((res["ok"], res["missing"], res["no_version"], res["unread"]), (False, 1, [], [root]))
                self.assertIn("no se pudo identificar el volumen", text)
                self.assertIn("Repite", text)
                self.assertNotIn("sin versión", text)
                fails.clear()
                res = recovery.recover("ab" * 8, target, None, [root])
            self.assertTrue(res["ok"], res)
            self.assertNotIn("no se pudo identificar", recovery.summary_text(res))
        some = {"ok": True, "restored": 1, "versions": {"/srv": "v"}, "missing": 3, "unread": ["/datos"], "unread_n": 2}
        text = recovery.summary_text(some)
        self.assertIn("2 fichero(s) sin devolver", text)
        self.assertIn("; 1 ", text)

    def test_one_noted_with_the_number_of_its_disk(self):
        b = {"root": self.d, "kind": "copies", "source": "/dev/mapper/vg-datos", "fstype": "xfs"}
        self.assertTrue(recovery._same_fs("copies|/dev/mapper/vg-datos|64769", b))
        for was in ("copies|/dev/mapper/vg-otro|64769", "lvm-thin|/dev/mapper/vg-datos|64769",
                    "copies|/dev/mapper/vg-datos|=9", "copies|/dev/mapper/vg-datos|?"):
            self.assertFalse(recovery._same_fs(was, b), was)
        self.assertFalse(recovery._same_fs("copies|/dev/sdb1|64769", {**b, "source": "/dev/sdb1"}))


if __name__ == "__main__":
    unittest.main()

"""rc8 · cebos contra ransomware (punto 3 de Mauricio): un documento verosímil y oculto en cada directorio de datos,
el primero en el orden en que ext4 lo devuelve; abrirlo para escribir se niega y para al proceso antes de que toque un
byte; leerlo señala al proceso, y su primer fichero destruido o cifrado lo congela."""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
import zipfile  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import ext4hash, gate, ransomcanary, ransomware  # noqa: E402
from pidfd_shim import legacy_signals  # noqa: E402  (0.1.2, 03-H15: el gate señala por procsig, no por os.kill)
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


# un descriptor que no puede estar abierto (por encima de cualquier RLIMIT_NOFILE): el gate hace fstat del cebo, y con
# un número pequeño (9) veía lo que otra prueba dejara abierto en el proceso (en Fedora, como root, un fichero ya
# borrado de una prueba de contención: «nlink» y la apertura se permitía)
NO_FD = 1 << 30


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        old = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")
        self.addCleanup(lambda: [os.environ.__setitem__(k, v) if v is not None else os.environ.pop(k, None)
                                 for k, v in old.items()])
        self.data = os.path.join(self.d, "srv")

    def dirs(self, spec):
        for rel, n in spec.items():
            p = os.path.join(self.data, rel)
            os.makedirs(p, exist_ok=True)
            for i in range(n):
                with open(os.path.join(p, f"doc{i}.txt"), "w") as f:
                    f.write("x")


class Ext4Hash(unittest.TestCase):
    """Comprobado contra `debugfs dx_hash` de e2fsprogs en un ext4 real (Ubuntu 24.04, un VPS, 10-dic-2026): la
    semilla y la variante con signo del superbloque de ese disco."""
    SEED = (620123620, 357491868, 1018165419, 1624569083)

    def test_the_same_hash_as_the_kernel(self):
        vectors = {"factura-1.pdf": (0xc558bdea, 0xfbbe43e4), "Ünïcode-ñ.docx": (0x1073cb7e, 0xfb397df9),
                   "a": (0x8a322482, 0xe84b85a4), ".bashrc": (0x3fe2584, 0xaf8319ed),
                   "x" * 70: (0x9c66ab8, 0xa4a5f94d)}
        for name, want in vectors.items():
            self.assertEqual(ext4hash.dirhash(name, ext4hash.DX_HASH_HALF_MD4, self.SEED), want, name)

    @staticmethod
    def _reference(name, version, seed):
        """fs/ext4/hash.c y lib/halfmd4.c paso a paso, sin ninguna prisa: contra esto se compara la cuenta de Arx."""
        m = 0xFFFFFFFF
        signed, tea = version < 3, version % 3 == 2
        raw = name.encode("utf-8", "surrogateescape")
        buf = list(seed) if any(seed) else [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
        words = 4 if tea else 8

        def block(msg, left):
            pad = (left | left << 8) & m
            pad = (pad | pad << 16) & m
            out, val = [], pad
            for i, ch in enumerate(msg[:words * 4]):
                val = ((ch - 256 if signed and ch > 127 else ch) + (val << 8)) & m
                if i % 4 == 3:
                    out.append(val)
                    val = pad
            return (out + [val] + [pad] * words)[:words]

        def md4(data):
            a, b, c, d = buf
            for rnd, (fun, k, shifts, order) in enumerate((
                    (lambda x, y, z: z ^ (x & (y ^ z)), 0, (3, 7, 11, 19), range(8)),
                    (lambda x, y, z: (x & y) + ((x ^ y) & z), 0o13240474631, (3, 5, 9, 13), (1, 3, 5, 7, 0, 2, 4, 6)),
                    (lambda x, y, z: x ^ y ^ z, 0o15666365641, (3, 9, 11, 15), (3, 7, 2, 6, 1, 5, 0, 4)))):
                for i, w in enumerate(order):
                    t = (a + fun(b, c, d) + data[w] + k) & m
                    t = (t << shifts[i % 4] | t >> (32 - shifts[i % 4])) & m
                    a, b, c, d = d, t, b, c
            return [(x + y) & m for x, y in zip(buf, (a, b, c, d))]

        for at in range(0, len(raw), words * 4):
            data = block(raw[at:], len(raw) - at)
            if tea:
                ext4hash._tea(buf, data)
            else:
                buf = md4(data)
        h, minor = (buf[0], buf[1]) if tea else (buf[1], buf[2])
        h &= m - 1
        return (0xFFFFFFFC if h == 0xFFFFFFFE else h), minor

    def test_the_same_result_for_any_name_seed_and_sign(self):
        import random
        rng = random.Random(7)
        letters = "abcXYZ019._-! ñÜ漢\udcff"
        for n in range(1500):
            name = "".join(rng.choice(letters[:15] if n % 2 else letters) for _ in range(rng.randint(1, 90)))
            seed = (0, 0, 0, 0) if n % 50 == 0 else tuple(rng.getrandbits(32) for _ in range(4))
            for version in (ext4hash.DX_HASH_HALF_MD4, ext4hash.DX_HASH_HALF_MD4_UNSIGNED,
                            ext4hash.DX_HASH_TEA, ext4hash.DX_HASH_TEA_UNSIGNED):
                self.assertEqual(ext4hash.dirhash(name, version, seed), self._reference(name, version, seed),
                                 (name, version, seed))

    def test_the_search_rests_along_the_way_and_finds_the_same_name(self):
        sb = {"dir_index": True, "seed": self.SEED, "version": ext4hash.DX_HASH_HALF_MD4}
        existing = [f"f{i}.txt" for i in range(1000)]
        rests = []
        with_rest = ext4hash.first_name(existing, sb, "c{}".format, rest=lambda: rests.append(1))
        self.assertEqual(with_rest, ext4hash.first_name(existing, sb, "c{}".format))
        self.assertGreaterEqual(len(rests), 1000 // ext4hash.REST_EVERY)

    def test_the_placing_thread_keeps_to_its_share(self):
        spent, slept = [0.0], []
        with mock.patch.object(ransomcanary.time, "thread_time", lambda: spent[0]), \
                mock.patch.object(ransomcanary.time, "sleep", slept.append):
            rest = ransomcanary.sparing(0.25)
            spent[0] = 0.001
            rest()
            self.assertEqual(slept, [])          # demasiado poco: se junta con lo siguiente
            spent[0] = 0.1
            rest()
            self.assertAlmostEqual(slept[0], 0.3)
            spent[0] = 100.0
            rest()
        self.assertEqual(slept[1], ransomcanary.PLACE_REST_MAX_S)

    def test_the_superblock_says_seed_version_and_sign(self):
        import struct
        raw = bytearray(1024)
        struct.pack_into("<H", raw, 0x38, ext4hash.MAGIC)
        struct.pack_into("<I", raw, 0x5C, ext4hash.EXT4_FEATURE_COMPAT_DIR_INDEX)
        struct.pack_into("<4I", raw, 0xEC, *self.SEED)
        raw[0xFC] = ext4hash.DX_HASH_HALF_MD4
        struct.pack_into("<I", raw, 0x160, ext4hash.EXT2_FLAGS_UNSIGNED_HASH)
        sb = ext4hash.parse_superblock(bytes(raw))
        self.assertEqual((sb["dir_index"], sb["seed"], sb["version"]),
                         (True, self.SEED, ext4hash.DX_HASH_HALF_MD4_UNSIGNED))
        self.assertIsNone(ext4hash.parse_superblock(bytes(1024)))   # no es ext4


class Content(Base):
    def test_every_bait_is_a_valid_document_of_its_format(self):
        for ext in ransomcanary.EXTS:
            data = ransomcanary.content(ext, 7)
            self.assertGreater(len(data), 15_000, ext)
            path = os.path.join(self.d, "c" + ext)
            with open(path, "wb") as f:
                f.write(data)
            self.assertIs(ransomware.destroyed(path), False, ext)          # empieza como su formato
            if ext != ".pdf":
                self.assertIsNone(zipfile.ZipFile(io.BytesIO(data)).testzip(), ext)
        self.assertEqual(ransomcanary.content(".docx", 7), ransomcanary.content(".docx", 7))


class Placement(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch("arx.modules.response.note_own_write", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)

    def test_one_hidden_bait_per_data_folder_first_for_whoever_sorts_by_name(self):
        self.dirs({"a": 5, "b": 2, "c/d": 4, ".oculto": 9})
        with mock.patch.object(ext4hash, "superblock", lambda path: None):
            done = ransomcanary.place([self.data], {})
        self.assertEqual(done["placed"], 2)                    # «b» tiene pocos ficheros y lo oculto no se toca
        for c in ransomcanary.load():
            name = os.path.basename(c["path"])
            self.assertTrue(name.startswith(".!"))
            self.assertEqual(sorted(os.listdir(os.path.dirname(c["path"])))[0], name)   # el primero por nombre
        again = ransomcanary.place([self.data], {})
        self.assertEqual((again["placed"], again["kept"]), (0, 2))   # intactos: no se reescriben

    def test_on_ext4_the_name_is_chosen_to_come_first_by_hash(self):
        sb = {"dir_index": True, "seed": (0x11111111, 0x22222222, 0x33333333, 0x44444444),
              "version": ext4hash.DX_HASH_HALF_MD4_UNSIGNED}
        existing = [f"factura-{i}.pdf" for i in range(300)]
        name, by_hash = ransomcanary.choose_name("/x", existing, sb, 42)
        self.assertTrue(by_hash)
        mine = ext4hash.dirhash(name, sb["version"], sb["seed"])
        self.assertLess(mine, min(ext4hash.dirhash(n, sb["version"], sb["seed"]) for n in existing))

    def test_never_in_what_a_web_server_serves(self):
        self.dirs({"www/html": 6, "docs": 6})
        with mock.patch.object(ransomcanary, "web_roots", lambda: [os.path.join(self.data, "www")]), \
                mock.patch.object(ext4hash, "superblock", lambda path: None):
            ransomcanary.place([self.data], {})
        self.assertEqual([os.path.basename(os.path.dirname(c["path"])) for c in ransomcanary.load()], ["docs"])

    def test_removal_only_takes_its_own_files(self):
        self.dirs({"a": 4, "b": 4})
        with mock.patch.object(ext4hash, "superblock", lambda path: None):
            ransomcanary.place([self.data], {})
        first, second = ransomcanary.load()
        with open(second["path"], "wb") as f:   # alguien escribió en él: ya no es nuestro, no se borra
            f.write(b"de otro")
        self.assertEqual(ransomcanary.remove_all(), 1)
        self.assertFalse(os.path.exists(first["path"]))
        self.assertTrue(os.path.exists(second["path"]))
        self.assertEqual(ransomcanary.load(), [])

    def pass_(self, now=None):
        with mock.patch.object(ext4hash, "superblock", lambda path: None):
            return ransomcanary.place([self.data], {}, now=now)

    def baits(self, rel):
        try:
            return [n for n in os.listdir(os.path.join(self.data, rel)) if n.startswith(".!")]
        except OSError:
            return []

    def test_a_folder_that_goes_and_comes_back_keeps_its_bait(self):
        self.dirs({"disk/papers": 5, "b": 4})
        self.pass_()
        before = {c["path"]: c["ino"] for c in ransomcanary.load()}
        away = os.path.join(self.d, "unplugged")
        os.rename(os.path.join(self.data, "disk"), away)
        done = self.pass_()
        self.assertEqual((done["placed"], done["total"]), (0, 1))
        self.assertEqual({c["path"]: c["ino"] for c in ransomcanary.load()}, before)
        s = ransomcanary.summary()
        self.assertEqual((s["baits"], s["intact"], s["away"]), (1, 1, 1))
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            ransomcanary.run_cli("list")
        self.assertIn("(su disco o su carpeta no está ahora)", out.getvalue())
        os.rename(away, os.path.join(self.data, "disk"))
        done = self.pass_()
        self.assertEqual((done["placed"], done["kept"]), (0, 2))
        self.assertEqual({c["path"]: c["ino"] for c in ransomcanary.load()}, before)

    def test_from_the_command_line_the_guard_does_the_pass(self):
        from arx.modules import canaryops
        self.dirs({"a": 5})
        asked = []
        with mock.patch.dict(canaryops._cli, {"on": True}), \
                mock.patch.dict(canaryops._role, {"since": None, "pid": None}), \
                mock.patch.object(canaryops, "_guardian_alive", lambda: True), \
                mock.patch.object(canaryops, "request", lambda op, args: asked.append((op, args)) or (0, ["done"])), \
                mock.patch.object(ransomcanary, "place", side_effect=AssertionError("here")), \
                mock.patch.object(ransomcanary, "remove_all", side_effect=AssertionError("here")), \
                mock.patch("sys.stdout", io.StringIO()) as out:
            self.assertEqual(ransomcanary.run_cli("place"), 0)
            self.assertTrue(ransomcanary.settings()["enabled"])
            self.assertEqual(ransomcanary.run_cli("remove"), 0)
            self.assertFalse(ransomcanary.settings()["enabled"])
        self.assertEqual(asked, [("baits", {"on": True}), ("baits", {"on": False})])
        self.assertEqual(out.getvalue(), "done\ndone\n")

    def test_the_guard_only_does_what_its_configuration_says(self):
        from arx.modules import canaries
        self.dirs({"a": 5})
        self.pass_()
        bait = ransomcanary.load()[0]["path"]
        ransomcanary.set_enabled(True)
        with mock.patch.object(ransomcanary, "TAKEN_WAIT_S", 0.3), \
                mock.patch.object(ransomcanary, "roots", lambda *_a: [self.data]):
            self.assertEqual(canaries.serve_op("baits", {"on": False})[0], 1)
            self.assertTrue(os.path.exists(bait))
            ransomcanary.set_enabled(False)
            self.assertEqual(canaries.serve_op("baits", {"on": True})[0], 1)
            self.assertEqual(canaries.serve_op("baits", {"on": False})[0], 0)
        self.assertFalse(os.path.exists(bait))
        self.assertEqual(ransomcanary.load(), [])

    def test_removing_during_a_pass_leaves_nothing_behind(self):
        self.dirs({"a": 5, "b": 4})
        inside, go = threading.Event(), threading.Event()

        def rest():
            inside.set()
            go.wait(5)
        one = threading.Thread(target=lambda: ransomcanary.place([self.data], rest=rest))
        one.start()
        self.assertTrue(inside.wait(5))
        two = threading.Thread(target=ransomcanary.remove_all)
        two.start()
        two.join(0.3)
        go.set()
        one.join(10)
        two.join(10)
        left = [n for _d, _s, names in os.walk(self.data) for n in names if n.startswith(".!")]
        self.assertEqual((left, ransomcanary.load()), ([], []))

    def test_a_pass_someone_waits_for_does_not_rest(self):
        rest = ransomcanary.sparing()
        with mock.patch.object(ransomcanary.time, "sleep") as slept, \
                mock.patch.object(ransomcanary.time, "thread_time", side_effect=[1.0, 1.5, 2.0]):
            with mock.patch.object(ransomcanary, "_asked", [1]):
                rest()
            self.assertFalse(slept.called)

    def test_a_renamed_folder_keeps_the_same_bait(self):
        self.dirs({"a": 5})
        self.pass_()
        (old,) = ransomcanary.load()
        os.rename(os.path.join(self.data, "a"), os.path.join(self.data, "z"))
        self.assertEqual(self.pass_()["placed"], 0)
        (new,) = ransomcanary.load()
        self.assertEqual((os.path.dirname(new["path"]), new["ino"]), (os.path.join(self.data, "z"), old["ino"]))
        self.assertEqual(len(self.baits("z")), 1)
        self.assertEqual(ransomcanary.identity(new), (new["dev"], new["ino"]))

    def test_two_folders_that_swap_names(self):
        self.dirs({"a": 5, "b": 5})
        with mock.patch.object(ransomcanary, "choose_name", lambda *a, **k: (".!Same_2026-00000.pdf", False)):
            self.pass_()
            inos = {c["ino"] for c in ransomcanary.load()}
            a, b, t = (os.path.join(self.data, n) for n in ("a", "b", "t"))
            os.rename(a, t), os.rename(b, a), os.rename(t, b)
            self.assertEqual(self.pass_()["placed"], 0)
        got = ransomcanary.load()
        self.assertEqual({c["ino"] for c in got}, inos)
        self.assertTrue(all(ransomcanary._intact(c) for c in got))

    def test_another_folder_in_its_place_gets_its_own(self):
        """What is under the mount point while the disk is out, and the disk back on top of it."""
        self.dirs({"disk": 5})
        self.pass_()
        disk, out, under = os.path.join(self.data, "disk"), os.path.join(self.d, "out"), os.path.join(self.d, "under")
        os.rename(disk, out)
        self.dirs({"disk": 4})
        self.assertEqual(self.pass_()["placed"], 1)
        self.assertEqual(len(ransomcanary.load()), 2)
        os.rename(disk, under), os.rename(out, disk)
        self.assertEqual(self.pass_()["placed"], 0)
        self.assertEqual(len(ransomcanary.load()), 2)
        self.assertEqual(len(self.baits("disk")), 1)

    def test_one_that_was_deleted_is_replaced_and_forgotten(self):
        self.dirs({"a": 5})
        self.pass_()
        (old,) = ransomcanary.load()
        os.unlink(old["path"])
        self.assertEqual(ransomcanary.summary()["away"], 0)
        self.assertEqual(self.pass_(now=5.0)["placed"], 1)
        self.assertEqual(len(ransomcanary.load()), 1)

    def test_a_copy_of_the_folder_is_not_its_bait(self):
        self.dirs({"a": 5})
        self.pass_()
        (old,) = ransomcanary.load()
        os.rename(os.path.join(self.data, "a"), os.path.join(self.d, "out"))
        shutil.copytree(os.path.join(self.d, "out"), os.path.join(self.data, "a2"))
        self.assertEqual(self.pass_(now=5.0)["placed"], 1)
        self.assertIn(old["ino"], {c["ino"] for c in ransomcanary.load() if c["path"] == old["path"]})

    def test_a_name_already_there_is_not_used_again(self):
        self.dirs({"a": 5})
        names = iter([".!taken.pdf", ".!taken.pdf", ".!free.pdf"])
        with open(os.path.join(self.data, "a", ".!taken.pdf"), "w") as f:
            f.write("of the person")
        with mock.patch.object(ransomcanary, "choose_name", lambda *a, **k: (next(names), False)):
            self.assertEqual(self.pass_()["placed"], 1)
        self.assertEqual([os.path.basename(c["path"]) for c in ransomcanary.load()], [".!free.pdf"])

    def test_the_ones_away_have_a_limit(self):
        items = [{"path": f"/nowhere/{i}/x", "dev": 1, "ino": i, "dir": 1, "at": i} for i in range(1, 8)]
        ransomcanary._save(items)
        with mock.patch.object(ext4hash, "superblock", lambda path: None):
            ransomcanary.place([self.data], {"ransomware": {"canary_max_dirs": 3}})
        self.assertEqual([c["at"] for c in ransomcanary.load()], [7, 6, 5])

    def test_removal_waits_for_the_disk_that_is_out(self):
        self.dirs({"disk": 5, "b": 5})
        self.pass_()
        disk, out = os.path.join(self.data, "disk"), os.path.join(self.d, "out")
        os.rename(disk, out)
        self.assertEqual(ransomcanary.remove_all(), 1)
        self.assertEqual(len(ransomcanary.load()), 1)
        os.rename(out, disk)
        self.assertEqual(ransomcanary.remove_all(), 1)
        self.assertEqual((ransomcanary.load(), self.baits("disk")), ([], []))

    def on_disk(self, name):
        """Lo que se apunte desde ahora es del disco `name`."""
        p = mock.patch.object(ransomcanary, "_disk", lambda folder: {"fs": name} if name else {})
        p.start()
        self.addCleanup(p.stop)

    def test_a_bait_that_was_changed_is_not_kept_as_pending(self):
        self.dirs({"docs": 5})
        self.pass_(now=1.0)
        (c,) = ransomcanary.load()
        with open(c["path"], "ab") as f:
            f.write(b"x")
        self.assertIs(ransomcanary._retire(c), False)
        self.assertTrue(os.path.exists(c["path"]))               # ya no es el que puso Arx: no lo toca
        self.assertEqual(ransomcanary.remove_all(), 0)
        self.assertEqual(ransomcanary.load(), [])

    def test_a_bait_that_cannot_be_removed_stays_written_down(self):
        self.dirs({"docs": 5})
        self.pass_(now=1.0)
        with mock.patch.object(ransomcanary, "_remove_one", lambda c: False):
            self.assertEqual(ransomcanary.remove_all(), 0)
        self.assertEqual(len(ransomcanary.load()), 1)
        self.assertEqual(ransomcanary.remove_all(), 1)

    def test_two_disks_that_take_turns_in_the_same_place(self):
        """La raíz de dos discos tiene el mismo número: la carpeta «es la misma» y el cebo de uno no está en el otro."""
        self.dirs({"disk": 5})
        disk, out = os.path.join(self.data, "disk"), os.path.join(self.d, "out")
        os.mkdir(out)
        self.on_disk("A")
        self.pass_(now=1.0)
        (a,) = ransomcanary.load()
        os.rename(a["path"], os.path.join(out, "a"))
        self.on_disk("B")
        self.assertEqual(self.pass_(now=2.0)["placed"], 1)
        self.assertEqual(ransomcanary.summary()["away"], 1)
        (b,) = [c for c in ransomcanary.load() if c["fs"] == "B"]
        self.assertNotEqual(a["path"], b["path"])
        for now in (3.0, 5.0):
            os.rename(b["path"], os.path.join(out, "b")), os.rename(os.path.join(out, "a"), a["path"])
            self.on_disk("A")
            self.assertEqual(self.pass_(now=now)["placed"], 0)
            self.assertTrue(ransomcanary._intact(a))
            os.rename(a["path"], os.path.join(out, "a")), os.rename(os.path.join(out, "b"), b["path"])
            self.on_disk("B")
            self.assertEqual(self.pass_(now=now + 1)["placed"], 0)
            self.assertEqual({c["ino"] for c in ransomcanary.load()}, {a["ino"], b["ino"]})
        self.assertEqual(len(self.baits("disk")), 1)
        self.assertTrue(disk)

    def test_a_deleted_folder_is_forgotten_when_its_disk_says_so(self):
        self.dirs({"2026-01-01": 5, "b": 4})
        self.pass_()
        shutil.rmtree(os.path.join(self.data, "2026-01-01"))
        with mock.patch.object(ransomcanary, "_find", lambda c: None):      # no se sabe: sigue apuntado
            self.assertEqual(ransomcanary.summary()["away"], 1)
            self.pass_()
            self.assertEqual(len(ransomcanary.load()), 2)
        with mock.patch.object(ransomcanary, "_find", lambda c: ""):
            self.assertEqual(ransomcanary.summary()["away"], 0)
            self.pass_()
        self.assertEqual([os.path.basename(os.path.dirname(c["path"])) for c in ransomcanary.load()], ["b"])

    def test_removal_finds_the_bait_of_a_renamed_folder(self):
        for handle, answers in ((False, False), (True, True), (True, False)):     # el último: su disco no contesta
            with self.subTest(handle=handle, answers=answers):
                self.dirs({"a": 5})
                self.pass_()
                (c,) = ransomcanary.load()
                new = os.path.join(self.data, "z")
                os.rename(os.path.join(self.data, "a"), new)
                there = os.path.join(new, os.path.basename(c["path"]))
                c.pop("handle", None)                     # en Linux, el de verdad
                ransomcanary._save([{**c, "fs": "A", "handle": {"type": 1, "bytes": "00"}} if handle else c])
                with mock.patch.object(ransomcanary, "_find", lambda c: there if answers else None), \
                        mock.patch.object(ransomcanary.sameinode, "handle",
                                          lambda *_a: {"type": 1, "bytes": "00"} if handle else None), \
                        mock.patch.object(ransomcanary, "roots", lambda cfg=None: [self.data]), \
                        mock.patch.object(ransomcanary, "web_roots", lambda: []):
                    self.assertEqual(ransomcanary.remove_all(), 1)
                self.assertEqual((ransomcanary.load(), self.baits("z")), ([], []))
                shutil.rmtree(new)

    def test_the_limit_keeps_first_what_is_of_a_known_disk(self):
        items = [{"path": f"/nowhere/{i}/x", "dev": 1, "ino": i, "dir": 1, "at": i, **({"fs": "A"} if i < 3 else {})}
                 for i in range(1, 8)]
        self.assertEqual([c["at"] for c in ransomcanary._newest(items, 3)], [2, 1, 7])

    def test_data_disks_mounted_below_get_baits_but_never_network_or_fuse(self):
        mounts = {"/": "ext4", "/srv/datos": "xfs", "/srv/nas": "nfs4", "/srv/s3": "fuse.s3fs", "/srv/vol": "btrfs"}
        cross = ransomcanary._crossing
        self.assertEqual(cross("/srv/datos", 2, 1, "ext4", mounts), "xfs")      # disco de datos aparte
        self.assertIs(cross("/srv/nas", 3, 1, "ext4", mounts), False)          # en red: el que cifra está en otra
        self.assertIs(cross("/srv/s3", 4, 1, "ext4", mounts), False)
        self.assertEqual(cross("/srv/vol/sub", 9, 5, "btrfs", mounts), "btrfs")  # subvolumen: otro st_dev, sin montaje
        for plain in ("vfat", "exfat", "ntfs3", "iso9660"):       # sin dueños ni identificadores que duren
            self.assertIs(cross("/srv/usb", 6, 1, "ext4", {**mounts, "/srv/usb": plain}), False, plain)
        self.assertIs(cross("/srv/raro", 9, 1, "ext4", mounts), False)         # otro dispositivo sin montaje en ext4
        self.assertEqual(cross("/srv/x", 1, 1, "ext4", mounts), "ext4")
        self.dirs({"a": 5})
        self.assertEqual(ransomcanary.candidate_dirs([self.data], mounts={"/": "nfs"}), [])   # la raíz misma, en red
        self.assertEqual(ransomcanary.candidate_dirs([self.data], mounts={"/": "fuse.sshfs"}), [])
        self.assertTrue(ransomcanary.candidate_dirs([self.data], mounts={"/": "overlay"}))   # un sistema sobre overlay
        with tempfile.NamedTemporaryFile("w", delete=False) as t:
            t.write("/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /srv/mis\\040datos xfs rw 0 0\n")
        self.addCleanup(os.unlink, t.name)
        self.assertEqual(ransomcanary.mount_types(t.name), {"/": "ext4", "/srv/mis datos": "xfs"})
        self.assertEqual(ransomcanary.fs_of("/srv/mis datos/a/b", ransomcanary.mount_types(t.name)), "xfs")

@_fakeproc.isolated
@legacy_signals
class TheGateDecides(Base):
    def syscall(self, text):
        root = os.path.join(self.d, "proc")
        task = os.path.join(root, "77", "task", "77")
        os.makedirs(task, exist_ok=True)
        for name, what in (("syscall", text), ("stack", "[<0>] fanotify_handle_event+0x1f0/0x3a0\n")):
            with open(os.path.join(task, name), "w") as f:
                f.write(what)
        return root

    def test_the_intent_of_the_open_in_progress(self):
        O_RDWR, O_WRONLY, O_TRUNC = os.O_RDWR, os.O_WRONLY, os.O_TRUNC
        cases = {f"257 0xffffff9c 0x7ffd1234 {hex(O_RDWR)} 0x0 0x0 0x0 0x7ffd 0x7f": "write",
                 f"257 0xffffff9c 0x7ffd1234 {hex(O_WRONLY | O_TRUNC)} 0x1b6 0x0 0x0 0x7ffd 0x7f": "write",
                 "257 0xffffff9c 0x7ffd1234 0x80000 0x0 0x0 0x0 0x7ffd 0x7f": "read",
                 "2 0x7ffd1234 0x0 0x0 0x0 0x0 0x0 0x7ffd 0x7f": "read",
                 "85 0x7ffd1234 0x1a4 0x0 0x0 0x0 0x0 0x7ffd 0x7f": "write",
                 "running": "unknown", "0 0x3 0x7ffd 0x1000 0x0 0x0 0x0 0x7ffd 0x7f": "unknown"}
        for text, want in cases.items():
            self.assertEqual(gate.open_intent(77, self.syscall(text), "x86_64"), want, text)
        self.assertEqual(gate.open_intent(78, self.syscall("x"), "x86_64"), "unknown")   # sin el proceso

    def test_opening_a_bait_to_write_is_denied_and_stopped_reading_is_allowed(self):
        g = gate.Gate.__new__(gate.Gate)
        g.queue, g.counts, g.written = [], __import__("collections").Counter(), __import__("threading").Event()
        g.pending_since = 0.0
        answers, kills = [], []
        g._respond = lambda efd, allow: answers.append(allow)
        with mock.patch.object(gate, "open_intent", lambda pid: "write"), \
                mock.patch.object(gate.os, "kill", lambda pid, sig: kills.append((pid, sig))), \
                mock.patch.object(gate, "_fd_path", lambda efd: "/srv/a/.!Facturas_2026-00001.xlsx"), \
                mock.patch.object(gate, "who", lambda pid: {"uid": 1000}), \
                mock.patch.object(gate, "_start_of", lambda pid: 555):
            g.handle_canary(NO_FD, 4242)
        self.assertEqual(answers, [False])
        self.assertEqual(kills, [(4242, gate.signal.SIGSTOP)])
        self.assertEqual((g.queue[-1]["intent"], g.queue[-1]["stopped"]), ("write", True))
        answers.clear()
        with mock.patch.object(gate, "open_intent", lambda pid: "read"), \
                mock.patch.object(gate, "_fd_path", lambda efd: "/srv/a/.!x.pdf"), \
                mock.patch.object(gate, "who", lambda pid: {}), mock.patch.object(gate, "_start_of", lambda pid: 1):
            g.handle_canary(NO_FD, 5151)
        self.assertEqual(answers, [True])
        self.assertEqual(g.queue[-1]["intent"], "read")

    def test_the_opener_not_yet_asleep_is_waited_for_a_few_milliseconds(self):
        # el gate puede leer el evento antes de que quien abre se duerma en la espera del permiso (otro núcleo)
        from arx.modules import opener
        root = self.syscall(f"257 0xffffff9c 0x7ffd1234 {hex(os.O_RDWR)} 0x0 0x0 0x0 0x7ffd 0x7f")
        real, seen = opener.syscall, []
        with mock.patch.object(opener, "syscall",
                               lambda path: seen.append(path) or (opener.RUNNING if len(seen) < 3 else real(path))):
            self.assertEqual(gate.open_intent(77, root, "x86_64", settle_s=30.0), "write")
        with mock.patch.object(opener, "syscall", lambda path: opener.RUNNING):
            self.assertEqual(gate.open_intent(77, root, "x86_64", settle_s=0.001), "unknown")

    def test_the_descriptor_it_got_says_the_intent_without_races(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        target = os.path.join(root, "cebo.xlsx")
        with open(target, "wb") as f:
            f.write(b"PK")
        os.makedirs(os.path.join(root, "77", "fd"))
        os.makedirs(os.path.join(root, "77", "fdinfo"))
        os.symlink(target, os.path.join(root, "77", "fd", "5"))
        os.symlink("/dev/null", os.path.join(root, "77", "fd", "1"))

        def info(flags):
            with open(os.path.join(root, "77", "fdinfo", "5"), "w") as f:
                f.write(f"pos:\t0\nflags:\t{flags:o}\nmnt_id:\t29\n")
        what = (target, "29", None)
        with mock.patch.object(gate, "stopped_state", lambda pid, root, wait_s=0: True):
            info(0o100002)                                               # O_RDWR | O_LARGEFILE
            self.assertEqual(gate.fd_intent(77, what, set(), root), "write")
            info(0o2100000)                                              # O_RDONLY | O_CLOEXEC
            self.assertEqual(gate.fd_intent(77, what, set(), root), "read")
            self.assertEqual(gate.fd_intent(77, what, {"5"}, root), "unknown")     # ya lo tenía
            self.assertEqual(gate.fd_intent(77, (target, "30", None), set(), root), "unknown")
            self.assertEqual(gate.fd_intent(77, None, set(), root), "unknown")

    def test_stopped_means_every_thread_stopped(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)

        def threads(**states):
            for tid, st in states.items():
                d = os.path.join(root, "90", "task", tid[1:])
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "stat"), "w") as f:
                    f.write(f"{tid[1:]} (python3) {st} 1 0 0")
        threads(t90="T", t91="R")       # el principal parado; el que abrió el cebo, aún volviendo de openat
        self.assertFalse(gate.stopped_state(90, root, wait_s=0.002))
        threads(t90="T", t91="T")
        self.assertTrue(gate.stopped_state(90, root))
        self.assertFalse(gate.stopped_state(91, root, wait_s=0))

    def gate(self):
        g = gate.Gate.__new__(gate.Gate)
        g.queue, g.counts, g.written = [], __import__("collections").Counter(), __import__("threading").Event()
        g.pending_since = 0.0
        self.answers, self.kills = [], []
        g._respond = lambda efd, allow: self.answers.append(allow)
        return g

    def test_without_the_intent_it_stops_allows_and_looks_at_what_it_opened(self):
        g = self.gate()
        common = (mock.patch.object(gate, "open_intent", lambda pid: "unknown"),
                  mock.patch.object(gate.os, "kill", lambda pid, sig: self.kills.append((pid, sig))),
                  mock.patch.object(gate.os, "fstat", lambda fd: mock.Mock(st_dev=1, st_ino=2, st_nlink=1, st_mode=0o100644, st_uid=0,
                                                                            st_size=9)),
                  mock.patch.object(gate, "stopped_state", lambda pid: True),
                  mock.patch.object(gate, "_fd_path", lambda efd: "/srv/a/.!x.docx"),
                  mock.patch.object(gate, "who", lambda pid: {"kind": "session", "cgroup": "user.slice/u.slice"}),
                  mock.patch.object(gate, "_start_of", lambda pid: 1),
                  # quien abre es del dueño del cebo (root): no la cuenta del 4242 que haya de verdad en el host de la
                  # prueba, que lo convertía en «trampa de otro usuario» y no se paraba a nadie
                  mock.patch.object(gate, "_fsuid", lambda pid: 0))
        for p in common:
            p.start()
        try:
            with mock.patch.object(gate, "fd_intent", lambda pid, what, before, until: "write"):
                g.handle_canary(NO_FD, 4242)
            self.assertEqual(self.answers, [True])                       # se permitió, pero está parado
            self.assertEqual(self.kills, [(4242, gate.signal.SIGSTOP)])  # y sigue parado: no escribió nada
            self.assertEqual((g.queue[-1]["intent"], g.queue[-1]["stopped"], g.queue[-1]["how"]),
                             ("write", True, "fdinfo"))
            self.answers.clear()
            self.kills.clear()
            with mock.patch.object(gate, "fd_intent", lambda pid, what, before, until: "read"):
                g.handle_canary(NO_FD, 5151)
            self.assertEqual(self.answers, [True])
            self.assertEqual(self.kills, [(5151, gate.signal.SIGSTOP), (5151, gate.signal.SIGCONT)])
            self.assertEqual((g.queue[-1]["intent"], g.queue[-1]["stopped"]), ("read", False))
        finally:
            for p in common:
                p.stop()

    def test_who_read_a_bait_is_stopped_at_its_first_encrypted_write_in_that_folder(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        folder = os.path.join(root, "docs")
        os.makedirs(os.path.join(root, "backup"))
        os.makedirs(folder)
        g = self.gate()
        g.bait_fd, g.readers, g.bait_dirs = 11, {}, {}
        marks = []

        class Libc:
            def fanotify_mark(self, fd, flags, mask, dirfd, path):
                marks.append((flags, mask, path.decode()))
                return 0
        g.libc = Libc()
        with mock.patch.object(gate, "_start_of", lambda pid: 555):
            g.watch_reader(4242, 555, os.path.join(folder, ".!Facturas_2026-00001.xlsx"))
            self.assertEqual(marks, [(gate.FAN_MARK_ADD | gate.FAN_MARK_ONLYDIR,
                                      gate.FAN_CLOSE_WRITE | gate.FAN_EVENT_ON_CHILD, folder)])

            def write(rel, data, pid=4242):
                p = os.path.join(root, rel)
                with open(p, "wb") as f:
                    f.write(data)
                fd = os.open(p, os.O_RDONLY)
                self.addCleanup(os.close, fd)
                with mock.patch.object(gate, "_fd_path", lambda efd: p), \
                        mock.patch.object(gate.os, "kill", lambda p_, sig: self.kills.append((p_, sig))), \
                        mock.patch.object(gate, "who", lambda p_: {"kind": "session"}):
                    g.bait_write(fd, pid)
            write("docs/nota.txt", b"texto normal " * 400)                    # en claro: nada
            write("backup/pack", os.urandom(8192))                            # cifrado, pero en otra carpeta: nada
            write("docs/otro.bin", os.urandom(8192), pid=999)                 # otro proceso: nada
            self.assertEqual((self.kills, list(g.queue)), ([], []))
            write("docs/factura.pdf.locked", os.urandom(8192))                # su copia cifrada al lado del cebo
        self.assertEqual(self.kills, [(4242, gate.signal.SIGSTOP)])
        self.assertEqual((g.queue[-1]["intent"], g.queue[-1]["stopped"]), ("encrypt", True))
        self.assertNotIn(4242, g.readers)
        f = gate.findings([{**g.queue[-1], "exe": "/tmp/.x/locker"}])
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("ransomware", "crit")])
        self.assertIn("primer fichero cifrado", f[0]["detail"])
        self.addCleanup(ransomware._baited.clear)
        g.readers[7] = {"start": 1, "dirs": {folder}, "at": 0.0}
        g.bait_dirs[folder] = 0.0
        marks.clear()
        g.expire_readers(now=gate.BAIT_WATCH_S + 1)                            # 10 minutos después: se deja de vigilar
        self.assertEqual((g.readers, g.bait_dirs), ({}, {}))
        self.assertEqual(marks[0][0], gate.FAN_MARK_REMOVE | gate.FAN_MARK_ONLYDIR)

    def test_the_gate_stops_the_second_destroyed_document_at_once(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        g = self.gate()
        g.destroyed, g.stopped_pids, g.data_marks = {}, set(), ["/srv"]
        uid = os.getuid()

        def close_write(name, data, pid=4242, exe="/tmp/.x/locker", owner_uid=uid):
            p = os.path.join(root, name)
            with open(p, "wb") as f:
                f.write(data)
            fd = os.open(p, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            real_open = open

            def fake_open(path, *a, **k):
                if str(path) == f"/proc/{pid}/status":
                    return io.StringIO(f"Uid:\t{owner_uid}\t{owner_uid}\t{owner_uid}\t{owner_uid}\n")
                return real_open(path, *a, **k)
            with mock.patch.object(gate, "_fd_path", lambda efd: p), \
                    mock.patch.object(gate.os, "readlink", lambda q: exe), \
                    mock.patch("builtins.open", fake_open), \
                    mock.patch.object(gate.os, "kill", lambda p_, sig: self.kills.append((p_, sig))), \
                    mock.patch.object(gate, "who", lambda p_: {"kind": "session",
                                                              "cgroup": "user.slice/user-1000.slice/session-3.scope"}), \
                    mock.patch.object(gate, "_start_of", lambda p_: 555):
                g.data_write(fd, pid, now=100.0)
        close_write("bien.docx", b"PK\x03\x04" + os.urandom(600))           # un guardado bueno: nada
        close_write("nota.txt", os.urandom(600))                             # sin formato que prometer: ni se mira
        close_write("a.pdf", os.urandom(600))                                 # el primero destruido: aún no
        self.assertEqual(self.kills, [])
        close_write("b.jpg.lockd", os.urandom(600))                           # el segundo: parado
        self.assertEqual(self.kills, [(4242, gate.signal.SIGSTOP)])
        rec = g.queue[-1]
        self.assertEqual((rec["intent"], rec["stopped"], len(rec["paths"])), ("destroy", True, 2))
        f = gate.findings([rec])[0]
        self.assertEqual((f["sev"], f["fp_key"]), ("crit", "ransomware|session-3.scope|/tmp/.x/locker"))
        self.addCleanup(ransomware._baited.clear)
        self.kills.clear()
        # journald con un descriptor ajeno: nunca. 0.1.2, 03-H1: por su identidad (el binario del sistema que corre ese
        # pid), que aquí se da por comprobada; un «journald» de /tmp sí se para (test_0112_cont_identity)
        real = gate.procid.protected
        with mock.patch.object(gate.procid, "protected",
                               lambda exe, pid=None, **k: "systemd-journald"
                               if (exe, pid) == ("/usr/lib/systemd/systemd-journald", 77) else real(exe, pid, **k)):
            for name in ("c.pdf", "d.png"):
                close_write(name, os.urandom(600), pid=77, exe="/usr/lib/systemd/systemd-journald")
        for name in ("e.pdf", "f.png"):                                      # lo destruido no es suyo: no se para
            close_write(name, os.urandom(600), pid=78, owner_uid=uid + 1)
        self.assertEqual(self.kills, [])

    def test_a_writer_you_already_accepted_is_let_go_without_an_alert(self):
        sigs = []
        ev = {"action": "bait", "intent": "destroy", "pid": 4343, "start": 9, "stopped": True, "exe": "/usr/bin/restic",
              "who": {"kind": "service", "unit": "copias.service", "cgroup": "system.slice/copias.service"},
              "paths": ["/srv/a.pdf", "/srv/b.pdf"], "path": "/srv/b.pdf"}
        self.addCleanup(ransomware.set_known, set(ransomware._known))
        self.addCleanup(ransomware._baited.clear)
        ransomware.set_known({"copias.service|/usr/bin/restic"})
        with mock.patch.object(gate.os, "kill", lambda p, sig: sigs.append((p, sig))), \
                mock.patch.object(gate, "_start_of", lambda p: 9):
            self.assertEqual(gate.findings([ev]), [])
        self.assertEqual(sigs, [(4343, gate.signal.SIGCONT)])
        ransomware.set_known(set())
        with mock.patch("arx.modules.response._learned_exception", lambda f: None):
            self.assertEqual([f["kind"] for f in gate.findings([ev])], ["ransomware"])   # sin aprender: aviso

    def test_one_process_per_file_adds_up_in_its_session_and_the_spawner_is_stopped(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        g = self.gate()
        g.destroyed, g.stopped_pids, g.data_marks = {}, set(), ["/srv"]
        uid = os.getuid()
        cg = "user.slice/user-1000.slice/session-9.scope"
        stat = {501: "501 (python3) S 500 1 1", 502: "502 (python3) S 500 1 1"}

        def close_write(name, pid):
            p = os.path.join(root, name)
            with open(p, "wb") as f:
                f.write(os.urandom(600))
            fd = os.open(p, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            real_open = open

            def fake_open(path, *a, **k):
                path = str(path)
                if path.endswith("/status"):
                    return io.StringIO(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
                if path.endswith("/stat") and path.startswith("/proc/"):
                    return io.StringIO(stat[int(path.split("/")[2])])
                return real_open(path, *a, **k)
            with mock.patch.object(gate, "_fd_path", lambda efd: p), \
                    mock.patch.object(gate.os, "readlink", lambda q: "/usr/bin/python3.12"), \
                    mock.patch("builtins.open", fake_open), \
                    mock.patch.object(gate.os, "kill", lambda p_, sig: self.kills.append((p_, sig))), \
                    mock.patch.object(gate, "who", lambda p_: {"kind": "session", "cgroup": cg}), \
                    mock.patch.object(gate, "_start_of", lambda p_: 7):
                g.data_write(fd, pid, now=50.0)
        close_write("a.pdf", 501)                           # cada hijo destruye uno
        self.assertEqual(self.kills, [])
        close_write("b.docx", 502)
        self.assertEqual(self.kills, [(502, gate.signal.SIGSTOP), (500, gate.signal.SIGSTOP)])
        rec = g.queue[-1]
        self.assertEqual(rec["parent"]["pid"], 500)
        self.addCleanup(ransomware._baited.clear)
        with mock.patch.object(gate, "_release_if_known", lambda e: False):
            f = gate.findings([rec])[0]
        self.assertEqual(f["target"]["pid"], 500)           # se contiene (y se suelta) al que los lanza

    def test_protected_daemons_match_the_response_module(self):
        from arx.modules import response
        self.assertEqual(set(gate._PROTECTED), set(response._PROTECTED_DAEMONS))

    def test_arx_itself_reading_a_bait_is_not_an_event(self):
        from arx.modules import selfprotect
        g, looked = self.gate(), []
        g._halt = lambda pid, birth=None: self.kills.append(pid) or True
        with mock.patch.object(gate, "who", lambda pid: {"kind": "service", "cgroup": "system.slice/arx.service"}), \
                mock.patch.object(selfprotect, "is_arx", lambda pid: pid == 4242), \
                mock.patch.object(selfprotect, "maybe_arx", lambda pid: pid == 4243), \
                mock.patch.object(gate, "_fd_path", lambda efd: "/srv/a/.!x.pdf"), \
                mock.patch.object(gate, "_start_of", lambda pid: 1), \
                mock.patch.object(gate, "open_intent", lambda pid: looked.append(pid) or "write"):
            g.handle_canary(NO_FD, 4242)
            self.assertEqual((self.answers, g.queue, looked), ([True], [], []))
            g.handle_canary(NO_FD, 4243)          # puede ser un servicio suyo recién arrancado: se apunta, sin pararlo
        self.assertEqual([(r["pid"], r["stopped"]) for r in g.queue], [(4243, False)])
        self.assertEqual(self.kills, [])

    def test_any_error_allows(self):
        g = gate.Gate.__new__(gate.Gate)
        g.queue, g.counts, g.written = [], __import__("collections").Counter(), __import__("threading").Event()
        g.pending_since, g.mode = 0.0, "prevent"
        answers = []
        g._respond = lambda efd, allow: answers.append(allow)
        with mock.patch.object(gate, "open_intent", lambda pid: 1 / 0):
            g.handle_canary(NO_FD, 4242)
        self.assertEqual(answers, [True])
        self.assertEqual([(r["action"], r["intent"], r["stopped"]) for r in g.queue], [("bait", "unknown", False)])


class TheGuardHears(Base):
    def test_a_bait_opened_to_write_is_critical_ransomware_and_reading_only_marks_the_process(self):
        self.addCleanup(ransomware._baited.clear)
        events = [{"action": "bait", "intent": "write", "pid": 4242, "start": 555, "exe": "/tmp/.x/locker",
                   "path": "/srv/a/.!Facturas.xlsx", "stopped": True, "who": {"unit": "session-3.scope", "uid": 1000}},
                  {"action": "bait", "intent": "read", "pid": 5151, "exe": "/usr/bin/grep", "path": "/srv/b/.!x.pdf",
                   "who": {"uid": 1000}}]
        out = gate.findings(events)
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("ransomware", "crit")])
        self.assertTrue(out[0]["target"]["stopped"])
        self.assertIn("antes de tocar un byte", out[0]["detail"])
        self.assertTrue(ransomware.canary_touched(5151))     # el que solo leyó queda señalado
        self.assertTrue(json.dumps(out))                       # serializable para el registro


class PlaceFromTheCommand(Base):
    """`arx canaries baits place` writes a list that the gate seals: with accounts it asks for one before starting."""

    def ask(self, governed, who=None):
        import argparse
        from arx import accounts, cli
        from arx.modules import contain
        asked = []
        with mock.patch.object(accounts, "governed", return_value=governed), \
                mock.patch.object(accounts, "authorize", lambda perm, act, **k: asked.append((perm, act)) or who), \
                mock.patch.object(contain, "bind"), mock.patch.object(cli, "_is_root", return_value=True), \
                mock.patch.object(ransomcanary, "run_cli", return_value=0) as run:
            rc = cli.cmd_canaries(argparse.Namespace(caction="baits", bait_action="place"))
        return rc, asked, run.called

    def test_with_accounts_it_asks_for_one(self):
        self.assertEqual(self.ask(True, "admin"), (0, [("configure", "canaries baits place")], True))

    def test_refused_places_nothing(self):
        self.assertEqual(self.ask(True, None), (1, [("configure", "canaries baits place")], False))

    def test_without_accounts_nothing_is_asked(self):
        self.assertEqual(self.ask(False), (0, [], True))


class DisksThatComeAndGo(unittest.TestCase):
    def table(self, *points):
        return [{"point": p, "dev": f"0:{i}", "source": f"/dev/v{i}", "root": "/"} for i, p in enumerate(points)]

    def test_only_what_touches_the_data_folders_counts(self):
        m, was = ransomcanary.Mounts(), ransomcanary.mounts_seen[0]
        one = self.table("/", "/srv")
        with mock.patch.object(ransomcanary.config, "mount_table", side_effect=lambda *a: one):
            self.assertFalse(m.changed(["/srv", "/home"]))   # la primera vez solo se apunta
            self.assertFalse(m.changed(["/srv", "/home"]))
            one = self.table("/", "/srv", "/var/lib/docker/overlay2/x/merged")
            self.assertFalse(m.changed(["/srv", "/home"]))
            one = self.table("/", "/srv", "/var/lib/docker/overlay2/x/merged", "/srv/disk")
            self.assertTrue(m.changed(["/srv", "/home"]))
            self.assertFalse(m.changed(["/srv", "/home"]))
            one = self.table("/", "/srv")
            self.assertTrue(m.changed(["/srv", "/home"]))
            one = None
            self.assertFalse(m.changed(["/srv", "/home"]))
        self.assertEqual(ransomcanary.mounts_seen[0], was + 2)

    def waited(self, changes, took=0.0):
        """Cuánto espera el guardián hasta la pasada siguiente, con un reloj de mentira."""
        from arx.modules import guard
        clock = [1000.0]

        class M:
            def changed(self, tops):
                return any(c <= clock[0] - 1000.0 < c + guard.CANARY_LOOK_S for c in changes)
        with mock.patch.object(guard.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(guard.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            guard._canaries_wait(M(), ["/srv"], 1000.0 - took)
        return clock[0] - 1000.0

    def test_the_next_pass(self):
        from arx.modules import guard
        self.assertEqual(self.waited([]), guard.CANARY_EVERY_S)
        self.assertEqual(self.waited([1000]), 1000 + guard.CANARY_SETTLE_S)
        self.assertEqual(self.waited([1000, 1020]), 1020 + guard.CANARY_SETTLE_S)
        self.assertEqual(self.waited([10]), guard.CANARY_GAP_S)
        self.assertEqual(self.waited([10], took=60.0), 1200.0)
        always = [1000 + guard.CANARY_LOOK_S * i for i in range(2000)]       # montajes que no paran: un tope
        self.assertLessEqual(self.waited(always), 1000 + guard.CANARY_GAP_S + guard.CANARY_LOOK_S)
        self.assertGreaterEqual(self.waited(always), 1000 + guard.CANARY_SETTLE_S)

    def real(self, *lines):
        from arx import config
        return config.parse_mountinfo("".join(f"{line}\n" for line in lines))

    def test_the_name_of_a_disk(self):
        from arx.modules import custodybook
        table = self.real("30 1 8:1 / / rw - ext4 /dev/sda1 rw", "40 30 0:44 / /tank/a rw - zfs tank/a rw")
        names, asked = {os.makedev(8, 1): ""}, []
        with mock.patch.object(ransomcanary.config, "mount_table", side_effect=lambda *a: table), \
                mock.patch.object(custodybook, "_disk_id", lambda dev: asked.append(dev) or names[dev]):
            self.assertEqual(ransomcanary._fs_id(None), "")
            self.assertEqual(ransomcanary._fs_id(table[1]), "zfs:tank/a")
            self.assertEqual(ransomcanary._fs_id(table[0]), "")
            names[os.makedev(8, 1)] = "uuid-1"                      # udev ya lo ha mirado
            self.assertEqual(ransomcanary._fs_id(table[0]), "uuid-1")
            self.assertEqual(ransomcanary._fs_id(table[0]), "uuid-1")
            self.assertEqual(len(asked), 2)
            table = self.real("30 1 8:1 / / rw - ext4 /dev/sda1 rw")     # otro montaje: el número puede ser de otro
            names[os.makedev(8, 1)] = "uuid-2"
            self.assertEqual(ransomcanary._fs_id(table[0]), "uuid-2")

    def test_where_is_it_now(self):
        table = self.real("30 1 8:1 / / rw - ext4 /dev/sda1 rw", "41 30 8:2 /sub/deep /mnt/part rw - xfs /dev/sda2 rw",
                          "42 30 8:2 / /mnt/all rw - xfs /dev/sda2 rw", "43 30 0:50 / /mnt/net rw - nfs4 h:/x rw")
        ids = {30: "A", 41: "B", 42: "B", 43: "B"}
        c, asked, says = {"fs": "B", "handle": {"type": 1, "bytes": "00"}}, [], {}
        with mock.patch.object(ransomcanary.config, "mount_table", side_effect=lambda *a: table), \
                mock.patch.object(ransomcanary, "_fs_id", lambda m: ids[m["id"]]), \
                mock.patch.object(ransomcanary, "_ask", lambda c, m: asked.append(m["id"]) or says.get(m["id"])):
            self.assertIsNone(ransomcanary._find(c))
            self.assertEqual(asked, [42, 41])          # primero el que lo enseña entero; ni otro disco ni la red
            says[41] = "/mnt/part/x"
            self.assertEqual(ransomcanary._find(c), "/mnt/part/x")
            says[42] = ""
            self.assertEqual(ransomcanary._find(c), "")
            self.assertIsNone(ransomcanary._find({"fs": "C", "handle": c["handle"]}))
            self.assertIsNone(ransomcanary._find({"fs": "B"}))

    def test_a_memory_disk_is_never_asked(self):
        table = self.real("44 30 0:60 / /srv/mem rw - tmpfs tmpfs rw", "45 30 0:61 / /srv/over rw - overlay overlay rw")
        with mock.patch.object(ransomcanary.config, "mount_table", side_effect=lambda *a: table), \
                mock.patch.object(ransomcanary, "_fs_id", lambda m: "B"), \
                mock.patch.object(ransomcanary, "_ask", side_effect=AssertionError("no es un disco")):
            self.assertIsNone(ransomcanary._find({"fs": "B", "handle": {"type": 1, "bytes": "00"}}))

    def test_a_disk_without_a_name_is_asked_through_the_folder_above(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        c = {"path": os.path.join(d, "x", "y", "bait"), "dev": os.stat(d).st_dev, "handle": {"type": 1, "bytes": "00"}}
        asked = []
        with mock.patch.object(ransomcanary.config, "mount_at", lambda p: ({"id": 1, "point": d}, p)), \
                mock.patch.object(ransomcanary, "_ask", lambda c, m: asked.append(m["id"]) or ""):
            self.assertEqual(ransomcanary._find(c), "")            # carpeta borrada: el disco dice que ya no existe
            self.assertEqual(asked, [1])
            self.assertIsNone(ransomcanary._find({**c, "dev": c["dev"] + 1}))      # queda otro disco: no se sabe
            self.assertIsNone(ransomcanary._find({**c, "handle": None}))
            self.assertEqual(asked, [1])

    def test_what_the_disk_answers(self):
        import errno
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        m, c = {"id": 7, "point": d}, {"handle": {"type": 1, "bytes": "00"}}
        for code, want in ((errno.ESTALE, ""), (errno.EPERM, None), (errno.EOPNOTSUPP, None)):
            with mock.patch.object(ransomcanary.config, "mount_at", lambda p: ({"id": 7}, p)), \
                    mock.patch.object(ransomcanary.sameinode, "open_handle", side_effect=OSError(code, "x")):
                self.assertEqual(ransomcanary._ask(c, m), want)
        with mock.patch.object(ransomcanary.config, "mount_at", lambda p: ({"id": 8}, p)), \
                mock.patch.object(ransomcanary.sameinode, "open_handle", side_effect=AssertionError("tapado por otro")):
            self.assertIsNone(ransomcanary._ask(c, m))


if __name__ == "__main__":
    unittest.main()

"""rc10 · ext4 leído del dispositivo (ficheros que un rootkit de kernel esconde a todo programa). Las imágenes de
tests/data/ext4 se hicieron con mkfs y un montaje real en Debian 13 (1 KiB con htree y un árbol de extents con nodo
índice; ext2 con bloques indirectos; 4 KiB, 64bit y datos en línea). Las de descriptores repartidos, igual: con
mkfs.ext4 -O meta_bg,^resize_inode, de 1 KiB (-g 256) y de 4 KiB con 64bit; la tercera, hecha pequeña y crecida montada
con resize2fs, que reparte solo los grupos nuevos.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import gzip  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import ext4raw, rootcheck  # noqa: E402

DATA = os.path.join(os.path.dirname(__file__), "data", "ext4")


def pattern(n):
    return b"".join((b"BLK%06d" % i).ljust(1024, b".") for i in range(n // 1024 + 1))[:n]


class Image(unittest.TestCase):
    def open(self, name):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, name)
        with gzip.open(os.path.join(DATA, name + ".gz")) as src, open(path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        return ext4raw.Ext4(fd)

    def test_ext4_htree_nested_and_files(self):
        fs = self.open("ext4.img")
        root = fs.listdir(fs.inode(ext4raw.ROOT_INO))
        self.assertTrue({"etc", "a", "big", "blob", "sparse", "lost+found"} <= set(root))
        big = fs.listdir(fs.lookup(["big"]))
        self.assertTrue(fs.lookup(["big"])["flags"] & 0x1000)              # indexado (htree): se lee lineal igual
        names = {n for n in big if n not in (".", "..")}
        self.assertEqual(len(names), 300)                                  # 299 + el escondido
        self.assertIn(".diamorphine_secret", names)
        self.assertNotIn("f150", names)                                    # borrado: no reaparece
        self.assertEqual(fs.read(fs.lookup(["etc", "hostname"])), b"hello\n")
        self.assertEqual(fs.read(fs.lookup(["a", "b", "c", "file"])), b"deep\n")
        self.assertEqual(fs.listdir(fs.lookup(["a"]))["link"][1], "link")
        self.assertEqual(fs.read(fs.lookup(["blob"])), pattern(300000))
        self.assertIsNone(fs.lookup(["etc", "nope"]))

    def test_group_descriptors_spread_over_the_disk(self):
        for name, first in (("metabg1k.img", 0), ("metabg4k.img", 0), ("crecido.img", 1)):
            with self.subTest(name):
                fs = self.open(name)
                self.assertTrue(fs.meta_bg)
                self.assertEqual(fs.first_meta_bg, first)
                self.assertEqual(fs.read(fs.lookup(["etc", "hostname"])), b"hello\n")
                for i in range(40):                                        # cada carpeta cae en un grupo distinto
                    self.assertEqual(fs.read(fs.lookup([f"d{i}", "f"])), b"fichero %d\n" % i)
                self.assertEqual(set(fs.listdir(fs.lookup(["lejos"]))), {".", ".."})

    def test_extent_tree_with_an_index_node_and_holes(self):
        fs = self.open("ext4.img")
        ino = fs.lookup(["sparse"])
        self.assertEqual(len(fs.extents(ino)), 12)
        data = fs.read(ino)
        for i in range(12):
            self.assertEqual(data[i * 65536:i * 65536 + 768], (b"S%02d" % i) * 256)
        self.assertEqual(data[768:65536], b"\0" * (65536 - 768))          # el hueco son ceros

    def test_chunks_match_read_with_holes_and_odd_chunk_sizes(self):
        fs = self.open("ext4.img")
        for name in ("sparse", "blob"):
            ino = fs.lookup([name])
            whole = fs.read(ino)
            for chunk in (1000, 4096, 1 << 20):
                self.assertEqual(b"".join(fs.chunks(ino, chunk)), whole, (name, chunk))
        ext2 = self.open("ext2.img")
        ino = ext2.lookup(["ind"])
        self.assertEqual(b"".join(ext2.chunks(ino, 3000)), pattern(400000))

    def test_a_huge_claimed_size_is_streamed_not_allocated(self):
        fs = self.open("ext4.img")
        ino = dict(fs.lookup(["etc", "hostname"]), size=1 << 40)       # «mide un terabyte»
        first = next(iter(fs.chunks(ino, 4096)))
        self.assertEqual(first[:6], b"hello\n")

    def test_ext2_indirect_blocks(self):
        fs = self.open("ext2.img")
        self.assertEqual(fs.read(fs.lookup(["ind"])), pattern(400000))    # directos, indirecto y doble
        self.assertEqual(fs.read(fs.lookup(["d", "y"])), b"x\n")

    def test_inline_data_and_64bit(self):
        fs = self.open("inline.img")
        self.assertTrue(fs.is64)
        small = fs.lookup(["small"])
        self.assertTrue(small["flags"] & ext4raw.INLINE_DATA_FL)
        self.assertEqual({n for n in fs.listdir(small) if n not in (".", "..")}, {"one", "two"})
        self.assertEqual(fs.read(fs.lookup(["tinyfile"])), b"tiny\n")

    def test_not_ext4(self):
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"\0" * 8192)
            f.flush()
            fd = os.open(f.name, os.O_RDONLY)
            try:
                with self.assertRaises(ext4raw.NotExt4):
                    ext4raw.Ext4(fd)
            finally:
                os.close(fd)


class HiddenFiles(unittest.TestCase):
    def setUp(self):
        rootcheck._state.pop("files", None)

    def test_a_name_on_disk_the_system_does_not_list(self):
        raw = {"/etc": {"passwd", "hosts", "diamorphine_secret"}}
        got = rootcheck.check_files(["/etc"], raw_fn=lambda d: set(raw[d]),
                                    list_fn=lambda d: ["passwd", "hosts"], pause=0)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["sev"], "crit")
        self.assertEqual(got[0]["target"]["names"], ["diamorphine_secret"])
        self.assertIn("/etc", got[0]["detail"])

    def test_what_comes_and_goes_between_reads_is_not_hidden(self):
        rounds = iter([{"passwd", "tmp.123"}, {"passwd"}])                # borrado entre la primera y la segunda
        got = rootcheck.check_files(["/tmp"], raw_fn=lambda d: next(rounds), list_fn=lambda d: ["passwd"], pause=0)
        self.assertEqual(got, [])

    def test_a_folder_that_cannot_be_read_raw_says_nothing(self):
        got = rootcheck.check_files(["/srv"], raw_fn=lambda d: None, list_fn=lambda d: [], pause=0)
        self.assertEqual(got, [])
        self.assertEqual(rootcheck._state["files"]["dirs"], 0)

    def test_newer_on_the_listing_is_fine(self):
        got = rootcheck.check_files(["/tmp"], raw_fn=lambda d: {"a"}, list_fn=lambda d: ["a", "just-created"],
                                    pause=0)
        self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()

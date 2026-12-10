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
import unittest  # noqa: E402
import zipfile  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import ext4hash, gate, ransomcanary, ransomware  # noqa: E402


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
    """Comprobado contra `debugfs dx_hash` de e2fsprogs en un ext4 real (Ubuntu 24.04, Hetzner, 10-dic-2026): la
    semilla y la variante con signo del superbloque de ese disco."""
    SEED = (620123620, 357491868, 1018165419, 1624569083)

    def test_the_same_hash_as_the_kernel(self):
        vectors = {"factura-1.pdf": (0xc558bdea, 0xfbbe43e4), "Ünïcode-ñ.docx": (0x1073cb7e, 0xfb397df9),
                   "a": (0x8a322482, 0xe84b85a4), ".bashrc": (0x3fe2584, 0xaf8319ed),
                   "x" * 70: (0x9c66ab8, 0xa4a5f94d)}
        for name, want in vectors.items():
            self.assertEqual(ext4hash.dirhash(name, ext4hash.DX_HASH_HALF_MD4, self.SEED), want, name)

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


class TheGateDecides(Base):
    def syscall(self, text):
        root = os.path.join(self.d, "proc")
        os.makedirs(os.path.join(root, "77"), exist_ok=True)
        with open(os.path.join(root, "77", "syscall"), "w") as f:
            f.write(text)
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
            g.handle_canary(9, 4242)
        self.assertEqual(answers, [False])
        self.assertEqual(kills, [(4242, gate.signal.SIGSTOP)])
        self.assertEqual((g.queue[-1]["intent"], g.queue[-1]["stopped"]), ("write", True))
        answers.clear()
        with mock.patch.object(gate, "open_intent", lambda pid: "read"), \
                mock.patch.object(gate, "_fd_path", lambda efd: "/srv/a/.!x.pdf"), \
                mock.patch.object(gate, "who", lambda pid: {}), mock.patch.object(gate, "_start_of", lambda pid: 1):
            g.handle_canary(9, 5151)
        self.assertEqual(answers, [True])
        self.assertEqual(g.queue[-1]["intent"], "read")

    def test_any_error_allows(self):
        g = gate.Gate.__new__(gate.Gate)
        g.queue, g.counts, g.written = [], __import__("collections").Counter(), __import__("threading").Event()
        g.pending_since = 0.0
        answers = []
        g._respond = lambda efd, allow: answers.append(allow)
        with mock.patch.object(gate, "open_intent", lambda pid: 1 / 0):
            g.handle_canary(9, 4242)
        self.assertEqual(answers, [True])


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


if __name__ == "__main__":
    unittest.main()

"""0.1.3 · Los tipos del núcleo (BTF) se leen una vez, se comparten entre los hilos que cargan programas y se sueltan
cuando ya nadie los pide; y en memoria ocupan poco más que el propio fichero.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import inspect  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm, gate, gaterelay, vitals  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402

STRUCT, UNION, FUNC = bpflsm.BTF.KIND_STRUCT, bpflsm.BTF.KIND_UNION, bpflsm.BTF.KIND_FUNC


def small():
    """Un BTF pequeño, con lo que se añadió en su orden: [(nombre, clase, vlen, tamaño o tipo)]."""
    b, want = BTFBuilder(), [("", 0, 0, 0)]

    def add(name, kind, vlen, size, extra=b""):
        want.append((name, kind, vlen, size))
        return b.add(name, kind, vlen, size, extra)
    add("int", 1, 0, 4, struct.pack("<I", 32))
    add("file", STRUCT, 1, 8, struct.pack("<III", b.s("f_mode"), 1, 0))
    add("file", FUNC, 0, 1)                                       # el mismo nombre, otra clase
    add("inode", UNION, 0, 8)
    add("file", STRUCT, 0, 16)                                    # repetido: vale el primero
    add("do_open", FUNC, 0, 1)
    return b, want


class TheTypesOfAKernel(unittest.TestCase):
    def test_each_type_as_it_was_written(self):
        b, want = small()
        t = bpflsm.BTF(b.blob())
        self.assertEqual(len(t.types), len(want))
        self.assertEqual([(t.name(x[0]), *x[1:4]) for x in t.types], want)
        self.assertEqual(t.types[-1], t.types[len(want) - 1])
        self.assertEqual(t.types[1:3], [t.types[1], t.types[2]])
        with self.assertRaises(IndexError):
            t.types[len(want)]

    def test_the_first_of_that_kind_with_that_name(self):
        t = bpflsm.BTF(small()[0].blob())
        self.assertEqual([t.find(STRUCT, "file"), t.find(FUNC, "file"), t.find(UNION, "inode")], [2, 3, 4])
        self.assertIsNone(t.find(STRUCT, "inode"))
        self.assertIsNone(t.find(FUNC, "open"))                    # el final de «do_open» no es una función
        self.assertIsNone(t.find(FUNC, ""))
        self.assertIsNone(t.find(1, "int"))                        # de esa clase no se busca
        self.assertEqual(t.member("file", "f_mode"), 0)

    def test_a_name_kept_as_the_end_of_another(self):
        """Un nombre puede apuntar al final de otro más largo, en vez de repetirse."""
        b, _want = small()
        raw = bytearray(b.blob())
        t = bpflsm.BTF(bytes(raw))
        whole = t.types[6][0]                                      # «do_open»
        struct.pack_into("<I", raw, t.types.at[6], whole + 3)      # y ahora, «open»
        again = bpflsm.BTF(bytes(raw))
        self.assertEqual(again.find(FUNC, "open"), 6)
        self.assertIsNone(again.find(FUNC, "do_open"))

    def test_the_names_a_module_takes_from_the_kernel(self):
        """El BTF de un módulo sigue los nombres del núcleo, y reutiliza los que ya estaban."""
        base = b"\0root\0vfs_inode\0"
        b = BTFBuilder()
        b.add("btrfs_inode", STRUCT, 0, 8)
        b.add("root", STRUCT, 0, 8)
        raw = bytearray(b.blob())
        plain = bpflsm.BTF(bytes(raw))
        struct.pack_into("<I", raw, plain.types.at[1], plain.types[1][0] + len(base))    # suyo: después de los otros
        struct.pack_into("<I", raw, plain.types.at[2], base.index(b"root"))              # del núcleo
        t = bpflsm.BTF(bytes(raw), str_base=len(base), type_base=100, base_strs=base)
        self.assertEqual((t.find(STRUCT, "btrfs_inode"), t.find(STRUCT, "root")), (1, 2))
        self.assertIsNone(t.find(STRUCT, "vfs_inode"))

    def test_what_is_not_btf(self):
        for raw in (b"", b"x" * 40):
            with self.assertRaises(ValueError):
                bpflsm.BTF(raw)
        raw = bytearray(small()[0].blob())
        struct.pack_into("<I", raw, bpflsm.BTF(bytes(raw)).types.at[4] + 4, 30 << 24)
        with self.assertRaises(ValueError):
            bpflsm.BTF(bytes(raw))


class OneForAll(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp()
        os.write(fd, small()[0].blob())
        os.close(fd)
        self.addCleanup(os.unlink, self.path)
        p = mock.patch.dict(bpflsm._kernel_btf, {"key": None, "btf": None, "at": 0.0})
        p.start()
        self.addCleanup(p.stop)
        self.parsed = []
        real = bpflsm.BTF.__init__

        def init(btf, *a, **kw):
            self.parsed.append(threading.current_thread().name)
            real(btf, *a, **kw)
        p = mock.patch.object(bpflsm.BTF, "__init__", init)
        p.start()
        self.addCleanup(p.stop)

    def test_read_once_for_every_thread(self):
        got, go = [], threading.Barrier(8)

        def ask():
            go.wait(10)
            got.append(bpflsm.kernel_btf(self.path))
        threads = [threading.Thread(target=ask) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual((len(got), len(set(map(id, got))), len(self.parsed)), (8, 1, 1))

    def test_another_file_is_read(self):
        first = bpflsm.kernel_btf(self.path)
        new = self.path + ".new"
        with open(new, "wb") as f:
            f.write(small()[0].blob())
        os.replace(new, self.path)
        self.assertIsNot(bpflsm.kernel_btf(self.path), first)
        self.assertEqual(len(self.parsed), 2)

    def test_let_go_when_nobody_asks(self):
        bpflsm.kernel_btf(self.path)
        at = bpflsm._kernel_btf["at"]
        self.assertFalse(bpflsm.rest_btf(at + bpflsm.BTF_KEEP_S - 1))
        self.assertIsNotNone(bpflsm._kernel_btf["btf"])
        self.assertTrue(bpflsm.rest_btf(at + bpflsm.BTF_KEEP_S + 1))      # (at + S) - at puede quedarse corto
        self.assertIsNone(bpflsm._kernel_btf["btf"])
        self.assertFalse(bpflsm.rest_btf(at + 1000))
        self.assertEqual(bpflsm.kernel_btf(self.path).find(STRUCT, "file"), 2)       # y se vuelve a leer

    def test_one_that_cannot_be_read_leaves_nothing_kept(self):
        with open(self.path, "wb") as f:
            f.write(b"x" * 40)
        with self.assertRaises(ValueError):
            bpflsm.kernel_btf(self.path)
        self.assertIsNone(bpflsm._kernel_btf["btf"])
        with self.assertRaises(OSError):
            bpflsm.kernel_btf(self.path + ".no")


class TheMemoryOfTheGate(unittest.TestCase):
    def test_one_arena(self):
        opts = []
        libc = mock.Mock()
        libc.mallopt.side_effect = lambda opt, val: opts.append((opt, val)) or 1
        with mock.patch.dict(vitals._malloc, {"libc": libc, "tuned": None}):
            self.assertTrue(vitals.tune_malloc(arenas=1))
        self.assertEqual(dict(opts)[vitals.M_ARENA_MAX], 1)

    def test_set_before_the_memory_is_locked_and_before_any_thread(self):
        relay = inspect.getsource(gaterelay.run)
        self.assertLess(relay.index("vitals.tune_malloc(arenas=1)"), relay.index("gate.secure_memory(UNIT)"))
        src = inspect.getsource(gate._run_service)
        at = src.index("vitals.tune_malloc(arenas=1)")
        for later in ("other_gate()", "own_gate_starts()", ".start()"):
            self.assertLess(at, src.index(later))
        self.assertIn("_b.rest_btf()", src[src.index("gate.2s.keeper_sync"):])


if __name__ == "__main__":
    unittest.main()

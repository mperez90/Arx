"""0.1.2 · nftrules: las reglas del núcleo, comparadas por lo que hacen."""
import errno
import os
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _nft_kernel import Kernel, attr  # noqa: E402

from arx.modules import dnsearly, nftrules, response, vitals  # noqa: E402

NEWRULE, NEWELEM = 6, 12


def expr(name: str, *attrs: bytes) -> bytes:
    return attr(1 | 0x8000, attr(1, name.encode() + b"\0") + attr(2 | 0x8000, b"".join(attrs)))


def rule(handle: int, *exprs: bytes, user: bytes = b"") -> tuple:
    return NEWRULE, attr(1, b"arx\0") + attr(2, b"cut\0") + attr(3, struct.pack("!Q", handle)) + \
        attr(4 | 0x8000, b"".join(exprs)) + (attr(7, user) if user else b"")


def element(key: bytes, data: bytes = b"", **other) -> bytes:
    return attr(1 | 0x8000, attr(1 | 0x8000, attr(1, key)) + (attr(2 | 0x8000, attr(2, data)) if data else b"") +
                b"".join(attr({"expires": 5}[k], v) for k, v in other.items()))


class Reading(unittest.TestCase):
    def setUp(self):
        self.said, self.gens = {}, iter([5] * 1000)
        for target, name, value in ((dnsearly, "_nft_request", lambda msg, attrs, dump=False, timeout=2.0: self.answer(msg, attrs)),
                                    (response, "_ruleset_generation", lambda: next(self.gens))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def answer(self, msg, attrs):
        name = [v.rstrip(b"\0").decode() for _k, v in nftrules._tlv(attrs)][-1]
        got = self.said.get((msg, name), errno.ENOENT)
        if isinstance(got, Exception):
            raise got
        return got

    def does(self, *exprs) -> str:
        self.said[(dnsearly.NFT_MSG_GETRULE, "cut")] = [rule(1, *exprs)]
        (r,) = nftrules.read("cut")
        return r.does

    def test_a_rule_has_its_handle_its_comment_and_what_it_does(self):
        self.said[(dnsearly.NFT_MSG_GETRULE, "cut")] = [
            rule(7, expr("meta", attr(2, b"\0\0\0\7")), user=b"\1\3xyz" + b"\0\6hola!\0"), rule(9, expr("ct"), expr("meta")), (99, b"")]
        a, b = nftrules.read("cut")
        self.assertEqual((a.handle, a.mark, b.handle, b.mark), (7, "hola!", 9, ""))
        self.assertNotEqual(a.does, b.does)
        self.assertEqual(len(b.does.split()), 2)
        self.assertEqual(nftrules._mark(b"\0"), "")

    def test_what_it_decides(self):
        def verdict(code, chain=b""):
            return attr(1, b"\0" * 4) + attr(2 | 0x8000, attr(2 | 0x8000, attr(1, struct.pack("!i", code)) + (attr(2, chain) if chain else b"")))
        for code, chain, want in ((1, b"", ("accept", "")), (0, b"", None), (3, b"", ("queue", "")), (5 << 16 | 3, b"", ("queue", "")),      # la cola 5
                                  (-3, b"x\0", ("jump", "x")), (-4, b"x\0", ("goto", "x")), (-5, b"", ("return", "")), (-1, b"", None)):
            self.assertEqual(nftrules._act(b"immediate", verdict(code, chain)), want, code)
        self.assertIsNone(nftrules._act(b"immediate", attr(1, b"\0\0\0\1") + verdict(1)[8:]))      # un valor, no una decisión

    def test_what_it_has_counted_is_not_part_of_the_rule(self):
        for name, moves, stays in (("counter", (1, 2), ()), ("quota", (4,), (1, 2)), ("last", (1, 2), ())):
            rest = [attr(k, b"\0\0\0\1") for k in stays]
            self.assertEqual(self.does(expr(name, *rest, *(attr(k, b"\0\0\0\7") for k in moves))),
                             self.does(expr(name, *rest, *(attr(k, b"\0\0\0\x09") for k in moves))), name)
        self.assertNotEqual(self.does(expr("quota", attr(1, b"\0\0\0\1"))), self.does(expr("quota", attr(1, b"\0\0\0\2"))))
        self.assertNotEqual(self.does(expr("limit", attr(1, b"\1"))), self.does(expr("limit", attr(1, b"\2"))))
        self.assertNotEqual(self.does(expr("ct"), expr("meta")), self.does(expr("meta"), expr("ct")))

    def inside(self, name, *elements):
        self.said[(nftrules.GETSETELEM, name)] = [(NEWELEM, attr(1, b"arx\0") + attr(2, name.encode() + b"\0") +
                                                   attr(3 | 0x8000, b"".join(elements)))]

    def test_a_set_without_a_name_is_what_it_has_inside(self):
        """`{ tcp, udp }`: el núcleo le pone un número, distinto cada vez."""
        def lookup(name):
            return self.does(expr("lookup", attr(1, name.encode() + b"\0"), attr(2, b"\1")))
        self.inside("__set0", element(b"\6"), element(b"\x11"))
        self.inside("__set4", element(b"\x11", expires=b"\0" * 8), element(b"\6"))
        self.inside("__set5", element(b"\6"), element(b"\x2f"))
        self.assertEqual(lookup("__set0"), lookup("__set4"))
        self.assertNotEqual(lookup("__set0"), lookup("__set5"))
        self.assertNotEqual(lookup("ok4"), lookup("ok6"))                                     # con nombre, el nombre
        self.inside("__map1", element(b"\0\x50", b"accept"))
        self.inside("__map2", element(b"\0\x50", b"drop"))
        self.assertNotEqual(lookup("__map1"), lookup("__map2"))
        self.said[(dnsearly.NFT_MSG_GETRULE, "cut")] = [rule(1, expr("lookup", attr(1, b"__set9\0")))]
        self.assertIsNone(nftrules.read("cut"))                                               # no se pudo leer lo de dentro

    def test_another_change_in_the_middle_is_read_again(self):
        self.said[(dnsearly.NFT_MSG_GETRULE, "cut")] = [rule(1, expr("ct"))]
        self.gens = iter([1, 2, 2, 2])
        self.assertEqual(len(nftrules.read("cut")), 1)
        self.gens = iter(range(100))
        self.assertIsNone(nftrules.read("cut"))
        self.gens = iter([None] * 9)
        self.assertIsNone(nftrules.read("cut"))

    def test_what_is_not_there_and_what_is_not_known(self):
        self.assertEqual((nftrules.read("cut"), nftrules.base("cut"), nftrules.dormant()), ([], False, False))
        for bad in (errno.EPERM, OSError(1, ""), [(99, b"")]):
            for msg, name in ((nftrules.GETCHAIN, "cut"), (dnsearly.NFT_MSG_GETTABLE, "arx")):
                self.said[(msg, name)] = bad
            self.assertEqual((nftrules.base("cut"), nftrules.dormant()), (None, None))
        self.said[(dnsearly.NFT_MSG_GETRULE, "cut")] = errno.EPERM
        self.assertIsNone(nftrules.read("cut"))

    def test_how_a_chain_is_hooked(self):
        hook = attr(4 | 0x8000, attr(1, struct.pack("!I", 3)) + attr(2, struct.pack("!i", -150)))
        rest = attr(5, struct.pack("!I", 1)) + attr(7, b"filter\0")
        for body, want in ((attr(3, b"cut\0") + hook + rest, nftrules.Base("filter", 3, -150, 1)), (attr(3, b"cut\0"), False),
                           (hook, None), (attr(4 | 0x8000, attr(1, b"\0")) + rest, None)):
            self.said[(nftrules.GETCHAIN, "cut")] = [(nftrules.NEWCHAIN, body)]
            self.assertEqual(nftrules.base("cut"), want)

    def test_a_table_that_is_asleep(self):
        for flags, want in ((0, False), (1, True), (3, True), (2, False)):
            self.said[(dnsearly.NFT_MSG_GETTABLE, "arx")] = [(0, attr(1, b"arx\0") + attr(2, struct.pack("!I", flags)))]
            self.assertIs(nftrules.dormant(), want)
        self.said[(dnsearly.NFT_MSG_GETTABLE, "arx")] = [(0, attr(1, b"arx\0"))]
        self.assertIs(nftrules.dormant(), False)


class Expected(unittest.TestCase):
    def setUp(self):
        self.k = Kernel(self)

    @staticmethod
    def text(table, rule_="accept"):
        return f"add table inet {table}\nadd chain inet {table} c\nadd rule inet {table} c ct state new\nadd rule inet {table} c {rule_}\n"

    def test_the_same_text_gives_the_same_rules_and_is_loaded_once(self):
        want = nftrules.expected(self.text, "c", "s")
        self.k.load(self.text("arx"))
        self.assertEqual(tuple(r.does for r in nftrules.read("c")), want)
        self.assertEqual(list(self.k.tables), ["arx"])                                         # la de referencia ya no está
        loads = len(self.k.loads)
        self.assertEqual(nftrules.expected(self.text, "c", "s"), want)
        self.assertEqual(len(self.k.loads), loads)
        nftrules.expected(self.text, "c", "otra")                                              # con otro nft, otra vez
        self.assertGreater(len(self.k.loads), loads)
        self.assertNotEqual(nftrules.expected(lambda t: self.text(t, "drop"), "c", "s"), want)

    def test_one_left_behind_does_not_get_in_the_way(self):
        want = nftrules.expected(self.text, "c", "s")
        (name,) = {x.split()[3] for x in self.k.loads[0].splitlines()}
        nftrules._known.clear()
        self.k.load(self.text(name) + f"add rule inet {name} c drop\n")
        self.assertEqual(nftrules.expected(self.text, "c", "s"), want)
        self.assertEqual(list(self.k.tables), [])

    def test_without_a_reference_it_says_so_and_asks_again(self):
        self.assertIsNone(nftrules.expected(lambda t: "add rule inet otra c accept\n", "c", "s"))
        with mock.patch.object(nftrules, "read", lambda *a: None):
            self.assertIsNone(nftrules.expected(self.text, "c", "s"))
        self.assertEqual(list(self.k.tables), [])
        self.assertIsNotNone(nftrules.expected(self.text, "c", "s"))

    def test_one_that_cannot_be_removed_is_counted(self):
        before = vitals.silenced_status(50)["total"]
        load = nftrules._load
        with mock.patch.object(nftrules, "_load", lambda t: load(t) and "add rule" in t):
            self.assertIsNotNone(nftrules.expected(self.text, "c", "s"))
        self.assertEqual(vitals.silenced_status(50)["total"], before + 1)


class Signature(unittest.TestCase):
    def test_another_nft_or_another_library_is_another_signature(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)

        def write(name, body, at):
            with open(f"{d}/{name}", "w", encoding="utf-8") as f:
                f.write(body)
            os.utime(f"{d}/{name}", ns=(at, at))
        write("nft", "a", 1)
        write("libnftables.so.1", "b", 1)
        seen = []
        with mock.patch.object(nftrules.runcmd, "tool", lambda name: f"{d}/nft"), mock.patch.object(nftrules, "_LIBS", (f"{d}/libnftables.so*",)):
            for change in (None, ("nft", "aa", 1), ("libnftables.so.1", "b", 2), ("libnftables.so.1", "bb", 2)):
                if change:
                    write(*change)
                seen.append(nftrules.signature())
            self.assertEqual(nftrules.signature(), seen[-1])
            os.unlink(f"{d}/nft")
            self.assertNotEqual(nftrules.signature(), seen[-1])
        self.assertEqual(len(set(seen)), 4)


if __name__ == "__main__":
    unittest.main()

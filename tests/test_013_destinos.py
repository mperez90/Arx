"""Arx 0.1.3 · a qué nombre llama cada conexión cifrada: el saludo de TLS y de QUIC, y lo que se manda a cada nombre.
Corre con:  python3 scripts/run_tests.py
"""
import functools
import os

os.environ["ARX_LANG"] = "es"

import random  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.ai import privacy  # noqa: E402
from arx.modules import boxnet, dnstunnel, egressbook, netcover, tlshello, tlswire, volume  # noqa: E402
from _nft_listing import listing  # noqa: E402
from test_0112_cobred_dns import response as dns  # noqa: E402
from test_0112_egreso import eyes  # noqa: E402
from test_0112_limred_beacon import NOW, reset  # noqa: E402

GB, MB = 1 << 30, 1 << 20
S3, HERE = "52.95.110.1", "192.0.2.10"
DCID = bytes.fromhex("8394c8f03e515708")
# RFC 9001, A.2: lo que va dentro del primer paquete de un cliente
RFC_CRYPTO = bytes.fromhex(
    "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b"
    "6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9"
    "caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d0002010100"
    "1c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff")


@functools.lru_cache
def client(name="bucket.s3.amazonaws.com", alpn=("h2", "http/1.1")) -> bytes:
    """El primer envío de un cliente de verdad: el de OpenSSL."""
    ctx = ssl.create_default_context()
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    if name is None:
        ctx.check_hostname = False
    got, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        ctx.wrap_bio(got, out, server_hostname=name).do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def hello(*exts, version=0x0303) -> bytes:
    """Un saludo hecho a mano, sin la cabecera del registro."""
    ext = b"".join(struct.pack("!HH", k, len(v)) + v for k, v in exts)
    body = struct.pack("!H", version) + bytes(32) + b"\0" + b"\0\2\x13\x01" + b"\1\0" + struct.pack("!H", len(ext)) + ext
    return b"\x01" + len(body).to_bytes(3, "big") + body


def sni(name: bytes) -> tuple[int, bytes]:
    return 0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name


def record(msg: bytes, size: int = 16384) -> bytes:
    return b"".join(b"\x16\x03\x01" + struct.pack("!H", len(msg[i:i + size])) + msg[i:i + size] for i in range(0, len(msg), size))


def initial(plain: bytes, dcid=DCID, version=1, number=2, token=b"", scid=b"") -> bytes:
    """El primer paquete de QUIC de un cliente, cifrado como manda la RFC 9001; el sello del final, a cero."""
    key, iv, hp = tlshello.quic_keys(version, dcid)
    pn = number.to_bytes(4, "big")
    kind = tlshello._QUIC[version][2]
    head = bytes([0xC0 | kind << 4 | 3]) + version.to_bytes(4, "big") + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    head += bytes([len(token)]) + token + (0x4000 | len(plain) + 20).to_bytes(2, "big")
    nonce = (int.from_bytes(iv, "big") ^ number).to_bytes(12, "big")
    w = tlshello._expand(key)
    pad = b"".join(tlshello._block(w, nonce + (i + 2).to_bytes(4, "big")) for i in range(len(plain) // 16 + 1))
    data = bytes(a ^ b for a, b in zip(plain, pad)) + bytes(16)
    mask = tlshello._block(tlshello._expand(hp), data[:16])
    return bytes([head[0] ^ mask[0] & 15]) + head[1:] + bytes(a ^ b for a, b in zip(pn, mask[1:])) + data


def crypto(at: int, data: bytes) -> bytes:
    return b"\x06" + (0x80000000 | at).to_bytes(4, "big") + (0x4000 | len(data)).to_bytes(2, "big") + data


def ip(data: bytes, sport=40000, dst=S3, dport=443, seq=1000, proto=6, src=HERE) -> bytes:
    if proto == 6:
        data = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 24, 0, 0, 0) + data
    else:
        data = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    if ":" in dst:
        return struct.pack("!IHBB", 6 << 28, len(data), proto, 64) + socket.inet_pton(socket.AF_INET6, src) + \
            socket.inet_pton(socket.AF_INET6, dst) + data
    return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(data), 0, 0, 64, proto, 0) + socket.inet_aton(src) + socket.inet_aton(dst) + data


def setUpModule():
    """El estado que se escriba, en un directorio de la prueba."""
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    # a mano: un `stopall` de una prueba quitaría el parche del módulo antes de tiempo
    before = os.environ.get("ARX_STATE_DIR")
    unittest.addModuleCleanup(lambda: os.environ.pop("ARX_STATE_DIR", None) if before is None else os.environ.update(ARX_STATE_DIR=before))
    os.environ["ARX_STATE_DIR"] = tmp.name


class Hello(unittest.TestCase):
    def test_what_a_real_client_says(self):
        data = client("Bucket.s3.amazonaws.com")
        got = tlshello.read(data)
        self.assertEqual((got.name, got.alpn, got.ech, got.odd, got.whole), ("bucket.s3.amazonaws.com", ("h2", "http/1.1"), False, False, True))
        self.assertTrue(got.print.startswith("t"))
        self.assertEqual(got.print.split("_")[1:], tlshello.read(client("otro.example")).print.split("_")[1:])  # no depende del nombre
        self.assertEqual(tlshello.read(client(None)).name, "")
        self.assertNotEqual(tlshello.read(client(None)).print, got.print)

    def test_cut_at_any_place(self):
        data = client()
        full = tlshello.read(data)
        for n in range(len(data)):
            got = tlshello.read(data[:n])
            self.assertFalse(tlshello.whole(data[:n]) and n > 5, n)
            if got is not None:
                self.assertFalse(got.whole)
                self.assertIn(got.name, ("", full.name))
        self.assertTrue(tlshello.whole(data))

    def test_in_many_small_records(self):
        msg = tlshello.message(client())
        self.assertEqual(tlshello.read(record(msg, 50)).name, "bucket.s3.amazonaws.com")
        self.assertIsNone(tlshello.message(record(msg, 50).replace(b"\x16\x03\x01", b"\x17\x03\x03", 1)))

    def test_what_is_not_a_name(self):
        for raw in (b"", b"a b.example", b"a\0.example", b"x" * 300, b"\xff\xfe.example", b"..", b"a\n.example"):
            got = tlshello.parse(hello(sni(raw)))
            self.assertEqual(got.name, "", raw)
        self.assertEqual(tlshello.parse(hello(sni(b"A.Example."))).name, "a.example")

    def test_two_names_are_none_to_trust(self):
        self.assertTrue(tlshello.parse(hello(sni(b"a.example"), sni(b"b.example"))).odd)

    def test_hidden(self):
        self.assertTrue(tlshello.parse(hello(sni(b"front.example"), (0xFE0D, b"\0" + bytes(40)))).ech)

    def test_garbage_and_sizes(self):
        rng, data = random.Random(7), client()
        start = time.monotonic()
        for _ in range(3000):
            bad = bytearray(data)
            for _x in range(rng.randrange(1, 9)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            got = tlshello.read(bytes(bad[:rng.randrange(len(bad) + 1)]))
            if got is not None:
                self.assertLessEqual(len(got.name), 253)
                self.assertLessEqual(len(got.print), 64)
        self.assertLess(time.monotonic() - start, 20)
        for raw in (b"", b"\x16", bytes(5), b"\x16\x03\x01\xff\xff" + b"\x01" * 70000, b"\x16\x03\x01\x00\x01\x01" * 5000,
                    record(hello(*[(i + 100, b"") for i in range(16000)])), record(b"\x01\xff\xff\xff" + bytes(1 << 20))):
            start = time.monotonic()
            tlshello.read(raw)
            tlshello.whole(raw)
            self.assertLess(time.monotonic() - start, 0.5)


class Quic(unittest.TestCase):
    def test_the_cipher(self):
        w = tlshello._expand(bytes(range(16)))
        self.assertEqual(tlshello._block(w, bytes.fromhex("00112233445566778899aabbccddeeff")).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_the_keys_of_both_versions(self):
        self.assertEqual([x.hex() for x in tlshello.quic_keys(1, DCID)], [
            "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"])
        self.assertEqual([x.hex() for x in tlshello.quic_keys(0x6B3343CF, DCID)], [
            "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"])

    def test_the_packet_of_the_standard(self):
        """El de la RFC 9001, A.2, desde su cabecera protegida: quien lo cifra aquí da los mismos octetos que están escritos allí."""
        packet = initial(RFC_CRYPTO + bytes(1162 - len(RFC_CRYPTO)))
        self.assertEqual(packet[:36].hex(), "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123")
        self.assertEqual(len(packet), 1200)
        dcid, pieces = tlshello.quic_open(packet)
        self.assertEqual((dcid, pieces), (DCID, [(0, RFC_CRYPTO[4:])]))
        self.assertEqual(tlshello.parse(tlshello.join(dict(pieces)), quic=True).name, "example.com")

    def test_out_of_order_and_with_other_frames(self):
        msg = hello(sni(b"cdn.example"), (57, bytes(30)))
        plain = b"\x01\0\0" + crypto(40, msg[40:]) + b"\x02\x05\x01\x00\x03" + crypto(0, msg[:40]) + bytes(900)
        for version in (1, 0x6B3343CF):
            _dcid, pieces = tlshello.quic_open(initial(plain, version=version, token=b"t" * 30, scid=b"abcd"))
            self.assertEqual(tlshello.parse(tlshello.join(dict(pieces)), quic=True).name, "cdn.example")

    def test_several_packets_in_one_datagram(self):
        msg = hello(sni(b"uno.example"))
        a, b = initial(crypto(0, msg[:20])), initial(crypto(20, msg[20:]), number=3)
        rtt = bytes([0xD0]) + a[1:14] + b"\0" + b"\x40\x20" + bytes(32)      # de otra clase: se salta por su longitud
        for data in (a + b, b + a, a + rtt + b, a + b + bytes(300)):
            who, pieces = tlshello.quic_open(data)
            self.assertEqual((who, sorted(pieces)), (DCID, [(0, msg[:20]), (20, msg[20:])]))
        other = initial(crypto(20, msg[20:]), dcid=b"otro")
        for tail in (other, b"\x40" + bytes(200), a[:30], b * 9):
            got = tlshello.quic_open(a + tail)[1]
            self.assertEqual(got[0], (0, msg[:20]))
            self.assertLessEqual(len(got), tlshello.PACKETS_MAX)
        self.assertEqual(len(tlshello.quic_open(a + other)[1]), 1)

    def test_broken(self):
        good, rng = initial(crypto(0, hello(sni(b"a.example"))) + bytes(1000)), random.Random(3)
        for n in (*range(0, 60), 100, 700):
            tlshello.quic_open(good[:n])
        for _ in range(60):
            bad = bytearray(good)
            for _x in range(4):
                bad[rng.randrange(60)] = rng.randrange(256)
            got = tlshello.quic_open(bytes(bad))
            for at, piece in got[1] if got else ():
                self.assertLessEqual(at + len(piece), tlshello.HELLO_MAX)
        for raw in (b"", b"\xc0", b"\x40" + good[1:], good[:1] + b"\0\0\0\0" + good[5:], good[:5] + b"\xff" + good[6:]):
            self.assertIsNone(tlshello.quic_open(raw))
        start = time.monotonic()
        tlshello.quic_open(good[:18] + b"\xff" * 9 + bytes(60000))
        self.assertLess(time.monotonic() - start, 1)


class Wire(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for d in (tlswire._flows, tlswire._boxed, tlswire._pending, tlswire._odd, dnstunnel._names, dnstunnel._past):
            d.clear()
            self.addCleanup(d.clear)
        self.said: list = []
        self.asked: dict = {}
        for target, name, new in ((tlswire, "_watchers", [self.said.append]), (tlswire, "desktop_uids", lambda *a, **k: self.desk),
                                  (dnstunnel, "names_of", lambda ip, now=None: self.asked.get(ip, []))):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.desk: frozenset = frozenset()
        self.asked[S3] = ["bucket.s3.amazonaws.com"]

    def test_one_packet(self):
        got = tlswire.note_packet(tlswire.PREFIX, 33, ip(client()), NOW)
        self.assertEqual(got.name, "bucket.s3.amazonaws.com")
        self.assertEqual(tlswire.name_of(40000, S3, 443, now=NOW), ("bucket.s3.amazonaws.com", "asked"))
        self.assertEqual(self.said[0]["alpn"], ("h2", "http/1.1"))
        self.assertEqual(self.said[0]["who"], 33)
        self.assertIsNone(tlswire.name_of(40000, S3, 443, now=NOW + tlswire.FLOW_TTL_S + 1))

    def test_ipv6(self):
        dst = "2600:1f18::1"
        self.asked[dst] = ["bucket.s3.amazonaws.com"]
        tlswire.note_packet(tlswire.PREFIX, 33, ip(client(), dst=dst, src="2001:db8::1"), NOW)
        self.assertEqual(tlswire.name_of(40000, dst, 443, now=NOW), ("bucket.s3.amazonaws.com", "asked"))

    def test_split_in_any_order_and_across_the_end_of_the_sequence(self):
        data = client(alpn=())
        for cut, base in ((1, 5), (5, 9000), (60, (1 << 32) - 30), (len(data) - 1, 7)):
            for order in ((0, 1), (1, 0)):
                tlswire._flows.clear()
                parts = [(tlswire.PREFIX if cut >= 6 else tlswire.PREFIX_MORE, data[:cut], base),
                         (tlswire.PREFIX_MORE, data[cut:], (base + cut) & 0xFFFFFFFF)]
                for i in order:
                    prefix, part, seq = parts[i]
                    tlswire.note_packet(prefix, 33, ip(part, seq=seq), NOW)
                if order == (0, 1):
                    self.assertEqual(tlswire.name_of(40000, S3, 443, now=NOW), ("bucket.s3.amazonaws.com", "asked"), cut)
                tlswire.expire(NOW + 100)
                self.assertFalse(tlswire._pending)

    def test_one_that_never_comes_whole(self):
        """Su conexión queda como la de quien no dice nombre: con el que se preguntó."""
        data = record(hello((21, bytes(400)), sni(b"otro.example")))
        self.assertIsNone(tlswire.note_packet(tlswire.PREFIX, 33, ip(data[:200]), NOW))
        self.assertIsNone(tlswire.name_of(40000, S3, 443, now=NOW))
        self.assertEqual(tlswire.expire(NOW + tlswire.PENDING_S + 1), 1)
        self.assertEqual(tlswire.name_of(40000, S3, 443, now=NOW + 20), ("bucket.s3.amazonaws.com", "none"))

    def test_quic_in_two_packets(self):
        msg = hello(sni(b"bucket.s3.amazonaws.com"), (57, bytes(600)))
        for n, at in ((1, 300), (2, 0)):
            plain = crypto(at, msg[at:] if at else msg[:300]) + bytes(700)
            tlswire.note_packet(tlswire.PREFIX_QUIC, 33, ip(initial(plain, number=n), proto=17), NOW)
        self.assertEqual(tlswire.name_of(40000, S3, 443, now=NOW), ("bucket.s3.amazonaws.com", "asked"))
        self.assertTrue(self.said[0]["quic"])

    def test_what_is_said_against_what_was_asked(self):
        say = lambda name, ip_=S3, ech=False: tlswire.agreed(name, ip_, ech, NOW)   # noqa: E731
        self.asked["203.0.113.9"] = []
        self.assertEqual(say("otro.s3.amazonaws.com"), ("bucket.s3.amazonaws.com", "other"))
        self.assertEqual(say(""), ("bucket.s3.amazonaws.com", "none"))
        self.assertEqual(say("front.example", ech=True), ("bucket.s3.amazonaws.com", "ech"))
        with mock.patch.object(dnstunnel, "resolved", lambda ip, now=None: False):
            self.assertEqual(say("www.example.com", "203.0.113.9"), ("", "unasked"))
        with mock.patch.object(dnstunnel, "resolved", lambda ip, now=None: None):
            self.assertEqual(say("www.example.com", "203.0.113.9"), ("www.example.com", "unknown"))

    def test_what_did_not_agree_is_kept(self):
        tlswire.note_packet(tlswire.PREFIX, 33, ip(client("www.example.com")), NOW)
        self.assertEqual(tlswire.said_of(33, S3, NOW), ("www.example.com", "other"))
        self.assertIsNone(tlswire.said_of(34, S3, NOW))

    def test_a_person_at_a_desktop(self):
        """De quien tiene un escritorio abierto solo se guarda el dominio."""
        self.desk = frozenset({1000})
        self.asked[S3] = []
        with mock.patch.object(dnstunnel, "resolved", lambda ip, now=None: None):
            tlswire.note_packet(tlswire.PREFIX, 1000, ip(client("alguien.blog.example.com")), NOW)
        self.assertEqual(tlswire.name_of(40000, S3, 443, now=NOW)[0], "example.com")
        self.assertNotIn("alguien", str((tlswire._flows, tlswire._odd)))

    def test_who_is_at_a_desktop(self):
        for name, text in (("1", "UID=1000\nTYPE=wayland\nCLASS=user\n"), ("2", "UID=0\nTYPE=tty\n"), ("3", "UID=120\nTYPE=x11\nCLASS=greeter\n")):
            with open(os.path.join(self.root, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        mock.patch.stopall()
        tlswire._desktop[0] = (-1e9, frozenset())
        self.addCleanup(tlswire._desktop.__setitem__, 0, (-1e9, frozenset()))
        self.assertEqual(tlswire.desktop_uids(5.0, self.root), frozenset({1000}))

    def test_packets_that_are_not_what_they_say(self):
        rng = random.Random(5)
        for raw in (b"", b"\x45", bytes(60), ip(b""), ip(client(), proto=17)[:30], b"\x60" + bytes(60)):
            for prefix in tlswire.MINE:
                self.assertIsNone(tlswire.note_packet(prefix, 33, raw, NOW))
        for i in range(2000):
            tlswire.note_packet(tlswire.PREFIX, 33, ip(client(None)[:rng.randrange(6, 90)], sport=i + 1), NOW)
        self.assertLessEqual(len(tlswire._pending), tlswire.PENDING_MAX)
        for i in range(200):
            tlswire.note_packet(tlswire.PREFIX_MORE, 33, ip(b"\x16" * 1400, sport=1999, seq=rng.randrange(1 << 32)), NOW)
        self.assertLessEqual(max(len(e["pieces"]) for e in tlswire._pending.values()), tlswire.PIECES_MAX)

    def test_two_containers_with_the_same_ports(self):
        for n in range(tlswire.FLOWS_MAX + 9):
            tlswire._note(("veth", n), (f"10.{n >> 8}.{n & 255}.1", 40000 + (n > 20), S3, 443), tlshello.read(client()), True, False, NOW)
        self.assertEqual(sum(map(len, tlswire._boxed.values())), len(tlswire._flows))        # el índice pierde lo mismo que la tabla
        self.assertEqual(tlswire._by_flow(("veth", 1), 40001, S3, 443, NOW), ("bucket.s3.amazonaws.com", "asked"))
        self.asked[S3] = ["bucket.s3.amazonaws.com", "otro.s3.amazonaws.com"]
        tlswire._note(("veth", 1), ("10.0.0.9", 40001, S3, 443), tlshello.read(client("otro.s3.amazonaws.com")), True, False, NOW)
        self.assertIsNone(tlswire._by_flow(("veth", 1), 40001, S3, 443, NOW))
        self.assertIsNone(tlswire._by_flow(("veth", 1), 40009, S3, 443, NOW))

    def test_how_much_each_connection_sent(self):
        tlswire.note_packet(tlswire.PREFIX, 33, ip(client()), NOW)
        self.addCleanup(tlswire._state.update, {"last": None, "boxes": None})
        tlswire._state.update(last=None, boxes=None)

        def key(uid, cg, sport, dst, dport):
            return struct.pack("=IQ", uid, cg) + struct.pack("!H", sport) + b"\0\0" + socket.inet_aton(dst) + struct.pack("!H", dport) + b"\0\0"
        self.assertEqual(tlswire._decode("tlsf4", key(33, 7, 40000, S3, 443)), (33, 7, 40000, S3, 443))
        from arx.modules import nftnl
        size = [5 * MB]
        with mock.patch.object(nftnl, "set_elements", lambda n: [{"key": key(33, 7, 40000, S3, 443)}] if n == "tlsf4" else None), \
                mock.patch.object(volume, "_count", lambda e, twice=False: (size[0], 0)), mock.patch.object(volume, "counts_twice", lambda: False):
            first = tlswire.read_kernel(NOW + 1)
            size[0] = 9 * MB
            second = tlswire.read_kernel(NOW + 2)
        self.assertEqual([(w, n) for w, _c, _h, _i, n in first], [(33, 5 * MB)])
        self.assertEqual(second, [(33, 7, "bucket.s3.amazonaws.com", S3, 4 * MB)])


class Rules(unittest.TestCase):
    BASE = "add set inet arx box_if {\nadd chain inet arx forward {\nadd chain inet arx output {\n"

    def test_one_copy_of_each_and_only_what_goes_out(self):
        text = tlswire.rules_text(listing(self.BASE))
        lines = text.split("\n")
        jumps = [x for x in lines if x.startswith(("add rule inet arx output", "add rule inet arx forward"))]
        self.assertEqual(len(jumps), 4)
        self.assertTrue(all("ct direction original" in x for x in jumps))
        self.assertTrue(all("oifname != lo" in x for x in jumps if " output " in x))
        logs = [x for x in lines if " log " in x]
        self.assertTrue(logs and all(f"group 9 snaplen {tlswire.SNAP}" in x for x in logs))
        self.assertTrue(all(any(f'"{p}"' in x for p in tlswire.MINE) for x in logs))
        self.assertNotIn("drop", text)

    def test_a_chain_is_there_before_somebody_jumps_to_it(self):
        for ih in (True, False):
            made = set()
            for line in tlswire.rules_text(listing(self.BASE), ih=ih).split("\n"):
                p = line.split()
                if p[:2] == ["add", "chain"]:
                    made.add(p[4])
                for word in ("goto", "jump"):
                    if word in p:
                        self.assertIn(p[p.index(word) + 1], made, line)

    def test_without_containers(self):
        self.assertNotIn("forward", tlswire.rules_text(listing("add chain inet arx output {\n")))
        self.assertNotIn("forward", tlswire.rules_text(listing(self.BASE), boxes=False))


class Asked(unittest.TestCase):
    def setUp(self):
        reset(self)
        for d in (dnstunnel._names, dnstunnel._past):
            d.clear()
            self.addCleanup(d.clear)
        self.addCleanup(dnstunnel._state.update, past_lost=dnstunnel._state["past_lost"])
        p = mock.patch.object(dnstunnel, "was_asked", lambda packet, now, asked: self.ours)
        p.start()
        self.addCleanup(p.stop)
        self.ours = True

    def test_an_answer_to_nobody(self):
        self.ours = False
        dnstunnel.note_response(dns("a.example.com", qid=1, ips=(S3,)), NOW)
        self.assertEqual(dnstunnel.names_of(S3, NOW), [])

    def test_by_which_names_an_address_was_reached(self):
        with mock.patch.object(tlswire, "desktop_uids", lambda *a: frozenset()):
            for i, name in enumerate(("a.s3.amazonaws.com", "b.s3.amazonaws.com")):
                dnstunnel.note_response(dns(name, qid=i, ips=(S3,)), NOW + i)
        self.assertEqual(dnstunnel.names_of(S3, NOW + 5), ["a.s3.amazonaws.com", "b.s3.amazonaws.com"])
        self.assertEqual(dnstunnel.names_of(S3, NOW + 3 * 86400), [])

    def test_with_a_desktop_only_the_domain(self):
        with mock.patch.object(tlswire, "desktop_uids", lambda *a: frozenset({1000})):
            dnstunnel.note_response(dns("alguien.blog.example.com", qid=1, ips=("203.0.113.7",)), NOW)
        self.assertEqual(dnstunnel.names_of("203.0.113.7", NOW), ["example.com"])

    def test_how_many_are_kept(self):
        for i in range(50):
            dnstunnel._name_at(S3, f"n{i}.example", NOW)
        self.assertEqual(len(dnstunnel.names_of(S3, NOW)), dnstunnel.NAMES_PER_IP)

    def test_one_that_was_asked_among_many(self):
        """En una dirección compartida se pregunta por más nombres de los que se guardan: el primero sigue siendo uno que se pidió."""
        for i in range(dnstunnel.NAMES_PER_IP + 1):
            dnstunnel._name_at(S3, f"n{i}.example", NOW + i)
        self.assertNotIn("n0.example", dnstunnel.names_of(S3, NOW + 60))
        self.assertEqual(tlswire.agreed("n0.example", S3, now=NOW + 60), ("n0.example", "asked"))
        self.assertEqual(tlswire.agreed("otro.example", S3, now=NOW + 60)[1], "other")
        self.assertEqual(tlswire.agreed("n0.example", S3, now=NOW + 86400 + 2)[1], "other")
        with mock.patch.object(dnstunnel, "PAST_MAX", 0):                  # ni de eso queda sitio: no se sabe
            dnstunnel._name_at(S3, "n99.example", NOW + 60)
            self.assertEqual(tlswire.agreed("otro.example", S3, now=NOW + 61), ("otro.example", "unknown"))
            dnstunnel._name_at("52.95.110.2", "uno.example", NOW + 60)
            self.assertEqual(tlswire.agreed("otro.example", "52.95.110.2", now=NOW + 61), ("uno.example", "other"))


class Loaded(unittest.TestCase):
    def test_rules_that_did_not_load_are_said(self):
        from arx.modules import doctor, guard, vitals
        for tls, mode, said in ((False, "on", True), (True, "on", False), (None, "on", False), (False, "unavailable", False)):
            watch = {"vitals": {"at": 1}, "net_cover": {"mode": mode, "tls": tls}}
            self.assertEqual(bool(netcover.rules_problem(watch)), said, (tls, mode))
            with mock.patch.object(guard, "watch_status", lambda w=watch: w), mock.patch.object(vitals, "problems", lambda v: ([], [])), \
                    mock.patch.object(vitals, "with_live_memory", lambda v: v), mock.patch.object(vitals, "silenced_note", lambda *a: ""), \
                    mock.patch.object(vitals, "summary", lambda *a: ""), mock.patch.object(doctor, "_net_watch_problems", lambda w: []):
                got = doctor.check_vitals({})
            self.assertEqual((got["status"], "nftables" in got["detail"]), (doctor.WARN if said else doctor.OK, said))
        for old in ({}, None, {"net_cover": None}):
            self.assertEqual(netcover.rules_problem(old), "")


class ByName(unittest.TestCase):
    """Lo que manda un actor a cada nombre de un dominio que es de muchos."""
    CG = {7: "system.slice/nginx.service", 8: "system.slice/restic.service"}

    def setUp(self):
        reset(self)
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        clean = {"last": {}, "acc": {}, "judged": 0.0, "reads": 1, "waiting": {}, "hosts": {}}
        volume._state.update(clean)
        self.addCleanup(volume._state.update, {k: type(v)() for k, v in clean.items()})
        for target, name, new in ((dnstunnel, "domain_of", lambda ip, now=None: "amazonaws.com" if ip == S3 else None),
                                  (tlswire, "said_of", lambda *a: None)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.known: dict = {}

    def day(self, d, sends, learning=False):
        """{(cuenta, cgroup, nombre): octetos del día}, todos a la misma dirección."""
        out = []
        for h in range(24):
            for (uid, cg, name), total in sends.items():
                key = (uid, cg, S3)
                volume._state["acc"][key] = volume._state["acc"].get(key, 0) + total // 24
                volume.note_name(uid, cg, name, S3, total // 24)
            now = NOW + (d * 24 + h) * 3600
            out += volume.judge(self.known, self.CG.get, eyes(learning=learning, now=now), now=now, force=True)
        return out

    def usual(self, sends):
        for d in range(9):
            self.assertEqual(self.day(d, sends, learning=True), [])
        for d in range(9, 12):
            self.assertEqual(self.day(d, sends), [])

    def test_a_new_name_with_volume_is_said_and_only_once(self):
        own = {(0, 8, "copias.s3.amazonaws.com"): 20 * GB}
        self.usual(own)
        found = self.day(12, {**own, (0, 8, "otro-sitio.s3.amazonaws.com"): 3 * GB})
        self.assertEqual({f["kind"] for f in found}, {"egress_volume"})
        self.assertIn("otro-sitio.s3.amazonaws.com", found[0]["detail"])
        self.assertEqual({f["target"].get("principal") for f in found}, {"unit:restic.service"})

    def test_a_new_name_among_many(self):
        """Con tantos nombres de siempre como caben en un dominio, uno nuevo también se juzga."""
        own = {(0, 8, f"copias{i}.s3.amazonaws.com"): GB for i in range(volume.HOSTS_EACH)}
        self.usual(own)
        found = self.day(12, {**own, (0, 8, "otro-sitio.s3.amazonaws.com"): 3 * GB})
        self.assertIn("otro-sitio.s3.amazonaws.com", " ".join(f["detail"] for f in found))

    def many(self, n):
        return {(0, 8, f"{chr(97 + i % 26)}{chr(97 + i // 26)}-copias.s3.amazonaws.com"): GB for i in range(n)}

    def test_more_usual_names_than_places_are_still_usual(self):
        """Los que no caben entran y salen de los que se siguen, y siguen siendo los de siempre: tampoco tras reiniciar."""
        own = self.many(volume.HOSTS_EACH + 8)
        for d in range(9):
            self.assertEqual(self.day(d, own, learning=True), [])
        for d in range(9, 21):
            if d == 14:
                egressbook.save(force=True)
                egressbook.reset()
            self.assertEqual(self.day(d, own), [], d)
        self.assertLessEqual(len(egressbook.part("away")), 9)

    def test_one_of_many_that_sends_much_more_is_said(self):
        """Repartido por todo el día, y sea cual sea el sitio que le tocó."""
        own = self.many(volume.HOSTS_EACH + 8)
        for d in range(9):
            self.day(d, own, learning=True)
        names = sorted(name for _uid, _cg, name in own)
        for d, name in ((12, names[0]), (13, names[-1])):
            found = self.day(d, {**own, (0, 8, name): 12 * GB})
            self.assertEqual([name in f["detail"] for f in found], [True], name)

    def test_what_is_set_aside_does_not_last_longer_for_it(self):
        """Guardar y devolver un nombre muchas veces no alarga su día ni lo hace crecer."""
        away, e = {}, {"first": 0, "max": GB, "host": 1, "last": 0, "h": {str(480000 + i): 100 for i in range(24)}}
        for _ in range(5):
            volume._set_aside(away, "unit:a|b", e)
            e = away.pop(volume._away("unit:a|b"))
        self.assertEqual(volume.day(e, 480023 * 3600), 2400)
        self.assertEqual(volume.day(e, 480048 * 3600), 0)

    def test_a_new_name_with_little_is_not(self):
        own = {(0, 8, "copias.s3.amazonaws.com"): 20 * GB}
        self.usual(own)
        self.assertEqual(self.day(12, {**own, (0, 8, "otro-sitio.s3.amazonaws.com"): 20 * MB}), [])

    def test_one_more_of_a_series_is_not(self):
        own = {(0, 8, f"trozo-{i}.s3.amazonaws.com"): 2 * GB for i in range(5)}
        self.usual(own)
        self.assertEqual(self.day(12, {**own, (0, 8, "trozo-77.s3.amazonaws.com"): 2 * GB}), [])

    def test_whose_and_where(self):
        volume._state["hosts"] = {}
        rows = [(33, 7, "b.s3.amazonaws.com", S3, 5), (33, 7, "amazonaws.com", S3, 5), (33, 7, "www.example.com", "203.0.113.4", 5),
                (1000, 9, "c.s3.amazonaws.com", S3, 5), (("veth1", "02:42:ac:11:00:02"), None, "d.s3.amazonaws.com", S3, 5)]
        with mock.patch.object(tlswire, "read_kernel", lambda: rows), mock.patch.object(tlswire, "desktop_uids", lambda: frozenset({1000})), \
                mock.patch.object(boxnet, "who", lambda i, m: ("image:app", "app")):
            volume.read_names()
        self.assertEqual(set(volume._state["hosts"]), {(33, 7, "b.s3.amazonaws.com"), ("image:app", None, "d.s3.amazonaws.com")})


class Private(unittest.TestCase):
    def test_the_name_of_a_customer_does_not_leave(self):
        a = privacy.Anonymizer(True)
        text = "unit:web.service sent 3 GB to facturas-acme.s3.amazonaws.com and asked api.github.com and www.python.org"
        out = a.text(text)
        self.assertNotIn("acme", out)
        self.assertIn("amazonaws.com", out)
        self.assertIn("api.github.com", out)
        self.assertIn("www.python.org", out)
        self.assertEqual(a.restore(out), text)
        self.assertEqual(a.text(text), out)


class Copies(unittest.TestCase):
    def test_the_rest_keeps_its_size(self):
        """El grupo copia lo que ocupa un saludo; de lo que no lo es, lo de siempre."""
        from test_0112_cobred_imds import nflog
        from arx.modules import imds
        big = bytes(3000)
        self.assertEqual([len(p[2]) for p in netcover.packets(nflog(imds.PREFIX_OUT, 33, big) + nflog(tlswire.PREFIX, 33, big))],
                         [netcover.COPY_RANGE, 3000])


if __name__ == "__main__":
    unittest.main()

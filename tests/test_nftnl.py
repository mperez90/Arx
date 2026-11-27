"""M5.5 · los elementos de un set de nftables por netlink, sin lanzar `nft` (`arx.modules.nftnl`).

Cada `nft list set` es un proceso (4–12 ms de CPU, y en el servicio más). `nftnl` pide el volcado al kernel con
NFT_MSG_GETSETELEM. Aquí, con un socket simulado que habla el formato del kernel (también con el flag NLA_F_NESTED que el
kernel pone) y, si se pide (ARX_TEST_REAL_NFT=1, con root y nft, en un netns propio), contra un kernel de verdad.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno
import shutil
import struct
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import nftnl  # noqa: E402

NEST = 0x8000
NBO = 0x4000
TYPE_NEWSETELEM = (nftnl.NFNL_SUBSYS_NFTABLES << 8) | nftnl.NFT_MSG_NEWSETELEM


def attr(kind, payload, flags=0):
    raw = struct.pack("=HH", 4 + len(payload), kind | flags) + payload
    return raw + b"\0" * ((-len(raw)) % 4)


def element(key, key_end=None, timeout=None, expires=None):
    body = attr(nftnl.NFTA_SET_ELEM_KEY, attr(nftnl.NFTA_DATA_VALUE, key), NEST)
    if key_end is not None:
        body += attr(nftnl.NFTA_SET_ELEM_KEY_END, attr(nftnl.NFTA_DATA_VALUE, key_end), NEST)
    if timeout is not None:
        body += attr(nftnl.NFTA_SET_ELEM_TIMEOUT, struct.pack("!Q", timeout), NBO)
    if expires is not None:
        body += attr(nftnl.NFTA_SET_ELEM_EXPIRATION, struct.pack("!Q", expires), NBO)
    return attr(nftnl.NFTA_LIST_ELEM, body, NEST)


def new_setelem(elements, set_name="seen4", table="arx", flags=nftnl.NLM_F_MULTI, seq=1):
    body = struct.pack("=BBH", 1, 0, 0)
    body += attr(nftnl.NFTA_SET_ELEM_LIST_TABLE, table.encode() + b"\0")
    body += attr(nftnl.NFTA_SET_ELEM_LIST_SET, set_name.encode() + b"\0")
    body += attr(nftnl.NFTA_SET_ELEM_LIST_ELEMENTS, b"".join(elements), NEST)
    return struct.pack("=IHHII", 16 + len(body), TYPE_NEWSETELEM, flags, seq, 0) + body


def done(seq=1, flags=nftnl.NLM_F_MULTI):
    return struct.pack("=IHHII", 20, nftnl.NLMSG_DONE, flags, seq, 0) + struct.pack("=i", 0)


def error(code, seq=1):
    return struct.pack("=IHHII", 36, nftnl.NLMSG_ERROR, 0, seq, 0) + struct.pack("=i", code) + b"\0" * 16


def egress(cg, proto, addr, port, v6=False):
    import ipaddress
    packed = ipaddress.IPv6Address(addr).packed if v6 else ipaddress.IPv4Address(addr).packed
    return struct.pack("=Q", cg) + bytes([proto]) + b"\0\0\0" + packed + struct.pack("!H", port) + b"\0\0"


class FakeSocket:
    """Un socket netlink que contesta con lo que se le da, y recuerda lo que se le pidió."""
    instances = []

    def __init__(self, replies):
        self.replies, self.sent, self.bound, self.timeout = list(replies), [], None, None
        FakeSocket.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        self.timeout = t

    def bind(self, addr):
        self.bound = addr

    def send(self, data):
        self.sent.append(data)

    def recv(self, n):
        if not self.replies:
            raise TimeoutError("sin respuesta")
        item = self.replies.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def kernel(*replies_per_socket):
    """Un `socket.socket` que da un FakeSocket por llamada, cada uno con sus respuestas."""
    FakeSocket.instances = []
    queue = list(replies_per_socket)

    def factory(*a, **k):
        return FakeSocket(queue.pop(0) if queue else [])
    return mock.patch.object(nftnl.socket, "socket", factory)


class TheRequest(unittest.TestCase):

    def test_it_asks_for_a_dump_of_the_elements_of_that_set(self):
        msg = nftnl.request("denied4", table="arx", seq=7)
        length, kind, flags, seq, pid = struct.unpack_from("=IHHII", msg)
        self.assertEqual(length, len(msg))
        self.assertEqual(kind, (10 << 8) | 13)                       # NFT_MSG_GETSETELEM
        self.assertEqual(flags, nftnl.NLM_F_REQUEST | nftnl.NLM_F_DUMP)
        self.assertEqual((seq, pid), (7, 0))
        self.assertEqual(struct.unpack_from("=BBH", msg, 16), (nftnl.NFPROTO_INET, 0, 0))
        attrs = dict(nftnl._attrs(msg[20:]))
        self.assertEqual(attrs[nftnl.NFTA_SET_ELEM_LIST_TABLE], b"arx\0")
        self.assertEqual(attrs[nftnl.NFTA_SET_ELEM_LIST_SET], b"denied4\0")

    def test_every_attribute_is_aligned_to_four_bytes(self):
        for name in ("a", "ab", "abc", "abcd", "denied4"):
            self.assertEqual(len(nftnl.request(name)) % 4, 0, name)


class TheReply(unittest.TestCase):

    def test_the_elements_of_several_datagrams_are_joined(self):
        k1, k2, k3 = (egress(7, 6, "1.2.3.4", 443), egress(7, 17, "8.8.8.8", 53), egress(9, 6, "10.0.0.1", 22))
        with kernel([new_setelem([element(k1), element(k2)]), new_setelem([element(k3)]), done()]):
            got = nftnl.set_elements("seen4")
        self.assertEqual([e["key"] for e in got], [k1, k2, k3])

    def test_the_end_of_the_dump_may_come_in_the_same_datagram_as_the_data(self):
        k = egress(7, 6, "1.2.3.4", 443)
        with kernel([new_setelem([element(k)]) + done()]):
            self.assertEqual([e["key"] for e in nftnl.set_elements("seen4")], [k])

    def test_the_kernel_flag_for_nested_attributes_and_byte_order_does_not_confuse_the_types(self):
        k = egress(7, 6, "1.2.3.4", 443)
        with kernel([new_setelem([element(k, timeout=86400000, expires=86399000)]), done()]):
            e = nftnl.set_elements("seen4")[0]
        self.assertEqual((e["timeout_ms"], e["expires_ms"], e["key_end"]), (86400000, 86399000, None))

    def test_the_end_of_a_range_is_kept(self):
        with kernel([new_setelem([element(b"\1\2\3\4", key_end=b"\1\2\3\5")]), done()]):
            e = nftnl.set_elements("x")[0]
        self.assertEqual((e["key"], e["key_end"]), (b"\1\2\3\4", b"\1\2\3\5"))

    def test_an_empty_set_is_an_empty_list_not_absent(self):
        with kernel([done()]):
            got = nftnl.set_elements("denied4")
        self.assertEqual(got, [])
        self.assertIsNot(got, nftnl.ABSENT)

    def test_a_set_or_table_that_does_not_exist_is_absent(self):
        with kernel([error(-errno.ENOENT)]):
            self.assertIs(nftnl.set_elements("nope"), nftnl.ABSENT)

    def test_any_other_error_means_use_nft(self):
        for code in (-errno.EPERM, -errno.EINVAL, -errno.EOPNOTSUPP, -1):
            with kernel([error(code)]):
                self.assertIsNone(nftnl.set_elements("seen4"), code)

    def test_an_empty_read_means_use_nft_not_a_spin(self):
        # RV de Q: netlink no entrega datagramas vacíos, pero si recv devolviera b"", el bucle no avanzaría
        with kernel([b""]):
            self.assertIsNone(nftnl.set_elements("seen4"))

    def test_an_ack_with_no_error_ends_the_dump(self):
        with kernel([error(0)]):
            self.assertEqual(nftnl.set_elements("seen4"), [])

    def test_an_interrupted_dump_is_asked_again(self):
        k = egress(7, 6, "1.2.3.4", 443)
        broken = [new_setelem([element(k)], flags=nftnl.NLM_F_MULTI | nftnl.NLM_F_DUMP_INTR), done()]
        with kernel(broken, [new_setelem([element(k)]), done()]):
            self.assertEqual(len(nftnl.set_elements("seen4")), 1)
        self.assertEqual(len(FakeSocket.instances), 2)

    def test_a_dump_that_keeps_being_interrupted_gives_up_to_nft(self):
        k = egress(7, 6, "1.2.3.4", 443)
        broken = [new_setelem([element(k)], flags=nftnl.NLM_F_MULTI | nftnl.NLM_F_DUMP_INTR), done()]
        with kernel(*[list(broken) for _ in range(nftnl.MAX_RETRIES + 1)]):
            self.assertIsNone(nftnl.set_elements("seen4"))
        self.assertEqual(len(FakeSocket.instances), nftnl.MAX_RETRIES + 1)

    def test_what_the_kernel_says_that_cannot_be_read_means_use_nft(self):
        for garbage in (b"", b"\0" * 7, struct.pack("=IHHII", 999, 1, 0, 0, 0), struct.pack("=IHHII", 8, 1, 0, 0, 0)):
            with kernel([garbage]):
                self.assertIsNone(nftnl.set_elements("seen4"), garbage)

    def test_a_socket_that_cannot_be_opened_or_never_answers_means_use_nft(self):
        with mock.patch.object(nftnl.socket, "socket", side_effect=OSError(errno.EAFNOSUPPORT, "x")):
            self.assertIsNone(nftnl.set_elements("seen4"))
        with kernel([TimeoutError("timed out")]):
            self.assertIsNone(nftnl.set_elements("seen4"))
        with kernel([PermissionError(errno.EPERM, "no")]):
            self.assertIsNone(nftnl.set_elements("seen4"))

    def test_an_absurd_number_of_elements_means_use_nft(self):
        k = egress(7, 6, "1.2.3.4", 443)
        with mock.patch.object(nftnl, "MAX_ELEMENTS", 3), kernel([new_setelem([element(k)] * 4), done()]):
            self.assertIsNone(nftnl.set_elements("seen4"))

    def test_an_element_without_a_key_is_not_an_element(self):
        with kernel([new_setelem([attr(nftnl.NFTA_LIST_ELEM, attr(nftnl.NFTA_SET_ELEM_TIMEOUT, struct.pack("!Q", 5)), NEST),
                                  element(b"abcd")]), done()]):
            self.assertEqual([e["key"] for e in nftnl.set_elements("x")], [b"abcd"])

    def test_it_waits_for_the_rest_while_the_dump_goes_on(self):
        a, b = egress(1, 6, "1.1.1.1", 1), egress(2, 6, "2.2.2.2", 2)
        with kernel([new_setelem([element(a)]), new_setelem([element(b)]), done()]):
            self.assertEqual(len(nftnl.set_elements("seen4")), 2)
        self.assertEqual(FakeSocket.instances[0].replies, [])

    def test_the_socket_is_bound_with_a_timeout_and_asked_once(self):
        with kernel([done()]):
            nftnl.set_elements("denied4", table="arx")
        sock = FakeSocket.instances[0]
        self.assertEqual(sock.bound, (0, 0))
        self.assertEqual(sock.timeout, nftnl.TIMEOUT_S)
        self.assertEqual(len(sock.sent), 1)
        self.assertEqual(sock.sent[0], nftnl.request("denied4", "arx", nftnl.NFPROTO_INET, seq=1))

    def test_other_messages_in_the_stream_are_ignored(self):
        k = egress(7, 6, "1.2.3.4", 443)
        other = struct.pack("=IHHII", 20, (10 << 8) | 1, 0, 1, 0) + b"\0" * 4        # un NEWTABLE suelto
        with kernel([other + new_setelem([element(k)]) + done()]):
            self.assertEqual(len(nftnl.set_elements("seen4")), 1)


class TheKeys(unittest.TestCase):

    def test_an_egress_key_of_ipv4(self):
        self.assertEqual(nftnl.egress_key(egress(4242, 6, "93.184.216.34", 443), v6=False),
                         (4242, "tcp", "93.184.216.34", 443))
        self.assertEqual(nftnl.egress_key(egress(2 ** 40 + 5, 17, "8.8.8.8", 53), v6=False), (2 ** 40 + 5, "udp", "8.8.8.8", 53))

    def test_an_egress_key_of_ipv6(self):
        self.assertEqual(nftnl.egress_key(egress(4242, 6, "2001:db8::1", 8443, v6=True), v6=True),
                         (4242, "tcp", "2001:db8::1", 8443))

    def test_the_ends_of_the_port_range(self):
        for port in (0, 1, 255, 256, 65535):
            self.assertEqual(nftnl.egress_key(egress(1, 6, "1.2.3.4", port), v6=False)[3], port)

    def test_a_protocol_that_is_not_tcp_or_udp_is_not_a_key(self):
        self.assertIsNone(nftnl.egress_key(egress(1, 1, "1.2.3.4", 0), v6=False))

    def test_a_key_of_the_wrong_size_is_not_a_key(self):
        good = egress(1, 6, "1.2.3.4", 443)
        for bad in (good[:-1], good + b"\0\0\0\0", b"", good[:8]):
            self.assertIsNone(nftnl.egress_key(bad, v6=False))
        self.assertIsNone(nftnl.egress_key(good, v6=True))     # una de ipv4 no es de ipv6

    def test_a_port_key(self):
        key = struct.pack("=Q", 4242) + bytes([17]) + b"\0\0\0" + struct.pack("!H", 3478) + b"\0\0"
        self.assertEqual(nftnl.port_key(key), (4242, "udp", 3478))
        self.assertIsNone(nftnl.port_key(key[:-1]))
        self.assertIsNone(nftnl.port_key(struct.pack("=Q", 1) + bytes([99]) + b"\0\0\0\0\0\0\0"))

    def test_a_cgroup_key(self):
        self.assertEqual(nftnl.cgroup_key(struct.pack("=Q", 370)), 370)
        self.assertEqual(nftnl.cgroup_key(struct.pack("=Q", 2 ** 63)), 2 ** 63)
        self.assertIsNone(nftnl.cgroup_key(b"\0" * 4))
        self.assertIsNone(nftnl.cgroup_key(b"\0" * 12))

    def test_a_scan_key(self):
        import ipaddress
        v4 = ipaddress.IPv4Address("203.0.113.7").packed + struct.pack("!H", 9001) + b"\0\0"
        v6 = ipaddress.IPv6Address("2001:db8::7").packed + struct.pack("!H", 80) + b"\0\0"
        self.assertEqual(nftnl.scan_key(v4, v6=False), ("203.0.113.7", 9001))
        self.assertEqual(nftnl.scan_key(v6, v6=True), ("2001:db8::7", 80))
        self.assertIsNone(nftnl.scan_key(v4, v6=True))
        self.assertIsNone(nftnl.scan_key(v4[:-1], v6=False))


@unittest.skipUnless(os.environ.get("ARX_TEST_REAL_NFT") == "1" and hasattr(os, "geteuid") and os.geteuid() == 0
                     and shutil.which("nft"), "necesita ARX_TEST_REAL_NFT=1, root y nft, en un netns propio")
class AgainstARealKernel(unittest.TestCase):
    """Lo mismo que Arx lee, contra nf_tables de verdad: una tabla de prueba, nunca la `arx` de un host."""

    TABLE = "arxnl_test"

    @classmethod
    def sh(cls, *args):
        return subprocess.run(["nft", *args], capture_output=True, text=True, check=True).stdout

    def setUp(self):
        subprocess.run(["nft", "delete", "table", "inet", self.TABLE], capture_output=True)
        self.sh("add", "table", "inet", self.TABLE)
        self.addCleanup(subprocess.run, ["nft", "delete", "table", "inet", self.TABLE], capture_output=True)
        cgs = [d.path for e in os.scandir("/sys/fs/cgroup") if e.is_dir() for d in os.scandir(e.path) if d.is_dir()]
        if len(cgs) < 1:
            self.skipTest("sin cgroups de nivel 2 visibles")
        self.cg = [(os.path.relpath(p, "/sys/fs/cgroup"), os.stat(p).st_ino) for p in cgs[:2]]
        self.cg += self.cg[:1] * (2 - len(self.cg))

    def add(self, name, decl, elems):
        self.sh("add", "set", "inet", self.TABLE, name, "{ " + decl + " }")
        self.sh("add", "element", "inet", self.TABLE, name, "{ " + elems + " }")

    def test_the_sets_arx_reads_come_back_as_nft_wrote_them(self):
        (pa, ia), (pb, ib) = self.cg
        k = "socket cgroupv2 level 2 . meta l4proto . ip daddr . th dport"
        self.add("seen4", f"typeof {k}; flags dynamic,timeout; timeout 1d; size 65535;",
                 f'"{pa}" . tcp . 93.184.216.34 . 443, "{pa}" . udp . 8.8.8.8 . 53, "{pb}" . tcp . 10.0.0.5 . 65535')
        got = nftnl.set_elements("seen4", table=self.TABLE)
        self.assertEqual(sorted(nftnl.egress_key(e["key"], False) for e in got),
                         sorted([(ia, "tcp", "93.184.216.34", 443), (ia, "udp", "8.8.8.8", 53), (ib, "tcp", "10.0.0.5", 65535)]))
        self.assertTrue(all(e["expires_ms"] for e in got))

    def test_ipv6_ports_cgroups_and_the_scan_sets(self):
        (pa, ia), (pb, ib) = self.cg
        self.add("seen6", "typeof socket cgroupv2 level 2 . meta l4proto . ip6 daddr . th dport; flags dynamic,timeout; "
                          "timeout 1d;", f'"{pa}" . tcp . 2001:db8::1 . 8443')
        self.add("seenp4", "typeof socket cgroupv2 level 2 . meta l4proto . th dport; flags dynamic,timeout; timeout 1d;",
                 f'"{pa}" . udp . 3478')
        self.add("watched2", "typeof socket cgroupv2 level 2;", f'"{pa}", "{pb}"')
        self.add("scan4", "type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m;",
                 "203.0.113.7 . 22, 203.0.113.7 . 9001")
        self.add("scan6", "type ipv6_addr . inet_service; flags dynamic,timeout; timeout 10m;", "2001:db8::7 . 80")
        t = self.TABLE
        self.assertEqual([nftnl.egress_key(e["key"], True) for e in nftnl.set_elements("seen6", table=t)],
                         [(ia, "tcp", "2001:db8::1", 8443)])
        self.assertEqual([nftnl.port_key(e["key"]) for e in nftnl.set_elements("seenp4", table=t)], [(ia, "udp", 3478)])
        self.assertEqual({nftnl.cgroup_key(e["key"]) for e in nftnl.set_elements("watched2", table=t)}, {ia, ib})
        self.assertEqual(sorted(nftnl.scan_key(e["key"], False) for e in nftnl.set_elements("scan4", table=t)),
                         [("203.0.113.7", 22), ("203.0.113.7", 9001)])
        self.assertEqual([nftnl.scan_key(e["key"], True) for e in nftnl.set_elements("scan6", table=t)], [("2001:db8::7", 80)])

    def test_an_empty_set_and_a_set_that_does_not_exist(self):
        self.sh("add", "set", "inet", self.TABLE, "vacio", "{ type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m; }")
        self.assertEqual(nftnl.set_elements("vacio", table=self.TABLE), [])
        self.assertIs(nftnl.set_elements("nope", table=self.TABLE), nftnl.ABSENT)
        self.assertIs(nftnl.set_elements("vacio", table="no_such_table"), nftnl.ABSENT)

    def test_a_big_set_is_read_whole(self):
        self.sh("add", "set", "inet", self.TABLE, "grande", "{ type ipv4_addr . inet_service; flags dynamic,timeout; "
                                                           "timeout 10m; size 65535; }")
        elems = ", ".join(f"10.{i // 250}.{i % 250}.1 . {1000 + i % 60000}" for i in range(3000))
        self.sh("add", "element", "inet", self.TABLE, "grande", "{ " + elems + " }")
        self.assertEqual(len(nftnl.set_elements("grande", table=self.TABLE)), 3000)


if __name__ == "__main__":
    unittest.main()

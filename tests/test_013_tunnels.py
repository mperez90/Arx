"""Arx 0.1.3 · tunnels: qué túneles del núcleo hay, con quién hablan, y qué se dice de uno nuevo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ipaddress  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import baseline, containers, execwatch, flowwatch, netcover, nethooks, tunnels, volume  # noqa: E402

OUT, IN, OTHER = "45.10.20.30", "10.0.0.9", "93.184.216.34"
WAS_THERE = tunnels._ipsec_there


def nla(kind: int, value: bytes) -> bytes:
    return struct.pack("=HH", 4 + len(value), kind) + value + b"\0" * (-len(value) % 4)


def link(index: int, name: str, kind: str, data: bytes = b"") -> tuple[int, bytes]:
    info = nla(1, kind.encode() + b"\0") + (nla(2 | 0x8000, data) if data else b"")
    return nethooks.RTM_NEWLINK, struct.pack("=BxHiII", 0, 1, index, 0, 0) + nla(3, name.encode() + b"\0") + nla(18 | 0x8000, info)


def sockaddr(ip: str, port: int) -> bytes:
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        return struct.pack("=H", socket.AF_INET) + struct.pack("!H", port) + a.packed + b"\0" * 8
    return struct.pack("=H", socket.AF_INET6) + struct.pack("!HI", port, 0) + a.packed + b"\0" * 4


def net(cidr: str) -> bytes:
    n = ipaddress.ip_network(cidr)
    return nla(0, nla(1, struct.pack("=H", 2)) + nla(2, n.network_address.packed) + nla(3, bytes([n.prefixlen])))


def wg_peer(key: bytes, ip: str | None, sent: int, nets=("10.8.0.2/32",)) -> bytes:
    return nla(0, nla(1, key) + (nla(4, sockaddr(ip, 51820)) if ip else b"") + nla(8, struct.pack("=Q", sent)) +
               nla(9, b"".join(net(n) for n in nets)))


def peer(key: str, endpoint: str | None = OUT, sent: int = 0, wide: bool = False, every: bool = False) -> dict:
    return {"key": key, "endpoint": endpoint, "port": 51820, "sent": sent, "wide": wide or every, "all": every}


def tunnel(name: str = "wg0", kind: str = "wireguard", peers=(), remote=None, index: int = 7, sent=None) -> dict:
    return {"index": index, "name": name, "kind": kind, "remote": remote, "peers": list(peers),
            "flows": [("", remote, sent)] if sent is not None else [(p["key"], p["endpoint"], p["sent"]) for p in peers]}


def policy(net: str, *ends, way: int = 1, action: int = 0, if_id: int = 0, mode: int = 1) -> tuple[int, bytes]:
    n = ipaddress.ip_network(net)
    sel = n.network_address.packed.ljust(16, b"\0") + bytes(24) + struct.pack("=HBB", 2 if n.version == 4 else 10, n.prefixlen, 0) + bytes(12)
    tmpl = b"".join(ipaddress.ip_address(e).packed.ljust(16, b"\0") + bytes(8) + struct.pack("=HH", 2 if ":" not in e else 10, 0) + bytes(20) +
                    bytes([mode, 0, 0, 0]) + bytes(12) for e in ends)
    body = sel + bytes(104) + bytes([way, action, 0, 0]) + bytes(4)
    assert (len(sel), len(body), len(tmpl)) == (56, 168, 64 * len(ends))
    return 19, body + (nla(5, tmpl) if ends else b"") + (nla(31, struct.pack("=I", if_id)) if if_id else b"")


def sa(end: str, spi: int, sent: int, if_id: int = 0, mode: int = 1) -> tuple[int, bytes]:
    a = ipaddress.ip_address(end)
    body = bytes(56) + a.packed.ljust(16, b"\0") + struct.pack("!I", spi) + bytes(4) + bytes(80) + struct.pack("=Q", sent) + bytes(24) + bytes(20) + \
        struct.pack("=HB", 2 if a.version == 4 else 10, mode) + bytes(9)
    assert len(body) == 224
    return 16, body + nla(1, b"clave secreta") + (nla(31, struct.pack("=I", if_id)) if if_id else b"")


class Netlink(unittest.TestCase):
    """Lo que contesta el núcleo, byte a byte."""

    def listed(self, *msgs):
        with mock.patch.object(nethooks, "_dump", lambda kind, body: list(msgs)):
            return tunnels.links()

    def test_only_what_takes_traffic_elsewhere(self):
        got = self.listed(link(1, "lo", "dummy"), link(2, "eth0", ""), link(3, "wg0", "wireguard"), link(4, "docker0", "bridge"),
                          link(5, "gre1", "gre", nla(6, bytes(4)) + nla(7, socket.inet_aton(OUT))),
                          link(6, "ip1", "ipip", nla(3, socket.inet_aton(OUT))),
                          link(7, "vx6", "vxlan", nla(2, bytes(4)) + nla(16, ipaddress.ip_address("2001:db8::1").packed)),
                          link(8, "flannel.1", "vxlan", nla(1, bytes(4))),
                          link(9, "vti0", "vti", nla(5, socket.inet_aton(IN))))
        self.assertEqual([(t["index"], t["name"], t["kind"], t["remote"]) for t in got],
                         [(3, "wg0", "wireguard", None), (5, "gre1", "gre", OUT), (6, "ip1", "ipip", OUT),
                          (7, "vx6", "vxlan", "2001:db8::1"), (8, "flannel.1", "vxlan", None), (9, "vti0", "vti", IN)])

    def test_the_ones_a_module_brings_are_not_a_tunnel_until_they_go_somewhere(self):
        self.assertEqual(self.listed(link(5, "gre0", "gre", nla(7, bytes(4))), link(6, "tunl0", "ipip")), [])
        self.assertEqual(self.listed(link(6, "tunl0", "ipip", nla(3, socket.inet_aton(OUT))))[0]["remote"], OUT)

    def test_a_mapped_address_is_the_one_it_maps(self):
        self.assertEqual(tunnels._addr(ipaddress.ip_address("::ffff:" + OUT).packed), OUT)
        self.assertIsNone(tunnels._addr(bytes(16)))

    def test_peers(self):
        a, b, c = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
        first = nla(8, wg_peer(a, OUT, 1000, ("0.0.0.0/0", "::/0")) + wg_peer(b, "2001:db8::7", 5, ("10.8.0.3/32", "fd00::3/128")))
        rest = nla(8, nla(0, nla(1, b) + nla(9, net("192.168.0.0/16"))) + wg_peer(c, None, 0, ("0.0.0.0/1", "128.0.0.0/1")))
        asked = []
        with mock.patch.object(tunnels, "_wg_family", lambda: 30), \
                mock.patch.object(tunnels, "_generic", lambda *a_: asked.append(a_) or [first, rest]):
            got = tunnels.peers(7)
        self.assertEqual(asked, [(30, 0, 1, nla(1, struct.pack("=I", 7)), True)])
        self.assertEqual([(p["endpoint"], p["port"], p["sent"], p["wide"], p["all"]) for p in got],
                         [(OUT, 51820, 1000, True, True), ("2001:db8::7", 51820, 5, True, False), (None, 0, 0, True, True)])
        self.assertEqual({len(p["key"]) for p in got}, {tunnels.PEER_SHOWN})

    def test_a_client_with_only_its_address(self):
        with mock.patch.object(tunnels, "_wg_family", lambda: 30), \
                mock.patch.object(tunnels, "_generic", lambda *a: [nla(8, wg_peer(b"\x01" * 32, OUT, 1, ("10.8.0.2/32", "fd00::2/128")))]):
            self.assertEqual([(p["wide"], p["all"]) for p in tunnels.peers(7)], [(False, False)])

    def test_one_wide_network_among_its_addresses_is_enough(self):
        for nets, want in ((("10.8.0.0/24", "10.8.0.2/32"), (True, False)), (("fd00::/64",), (True, False)),
                           (("0.0.0.0/0", "10.8.0.2/32"), (True, True))):
            with mock.patch.object(tunnels, "_wg_family", lambda: 30), \
                    mock.patch.object(tunnels, "_generic", lambda *a, nets=nets: [nla(8, wg_peer(b"\x01" * 32, OUT, 1, nets))]):
                self.assertEqual([(p["wide"], p["all"]) for p in tunnels.peers(7)], [want], nets)

    def test_generic_netlink_until_done(self):
        def msg(typ, body):
            return struct.pack("=IHHII", 16 + len(body), typ, 2, 1, 0) + body

        class Sock:
            chunks = [msg(30, b"\0\1\0\0" + nla(2, b"wg0\0")), msg(30, b"\0\1\0\0" + nla(2, b"wg1\0")) + msg(3, bytes(4))]
            sent: list = []

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                pass

            def settimeout(self, _t):
                pass

            def send(self, data):
                self.sent.append(data)

            def recv(self, _n):
                return self.chunks.pop(0)
        with mock.patch.object(tunnels.socket, "socket", lambda *a: Sock()):
            self.assertEqual(tunnels._generic(30, 0, 1, b"", True), [nla(2, b"wg0\0"), nla(2, b"wg1\0")])
            size, typ, flags, _seq, _pid, cmd, version = struct.unpack_from("=IHHIIBB", Sock.sent[0])
            self.assertEqual((size, typ, flags, cmd, version), (20, 30, 0x301, 0, 1))
            Sock.chunks = [msg(2, struct.pack("=i", -1))]
            with self.assertRaises(OSError):
                tunnels._generic(30, 0, 1, b"", True)


class Ipsec(unittest.TestCase):
    """Las políticas y las asociaciones que contesta el núcleo."""

    def setUp(self):
        self.policies, self.sas, self.asked = [], [], []
        for obj, name, fn in ((tunnels, "_ipsec_there", lambda: True), (nethooks, "_dump", self.dump)):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def dump(self, kind, body, family=0, one=False):
        self.asked.append((kind, family))
        return {21: self.policies, 18: self.sas}.get(kind, [])

    def test_where_the_policies_send(self):
        self.policies = [policy("192.168.5.0/24", OUT), policy("10.11.0.0/16", OUT, way=0), policy("0.0.0.0/0", OTHER), policy("10.8.0.2/32", OUT),
                         policy("10.8.0.3/32", OTHER), policy("fd00::/64", "2001:db8::1"), policy("10.9.0.0/16", OUT, action=1),
                         policy("10.9.0.0/16", OUT, mode=0), policy("10.10.0.0/16")]
        self.sas = [sa(OUT, 0xc1, 700), sa(OUT, 0xc2, 50), sa(IN, 0xc3, 9), sa("2001:db8::1", 0xc4, 8), sa(OUT, 0xc5, 7, mode=0)]
        (got,) = tunnels.ipsec()
        self.assertEqual(got["if_id"], 0)
        self.assertEqual([(p["key"], p["endpoint"], p["wide"], p["all"]) for p in got["peers"]],
                         [("192.168.5.0/24", OUT, True, False), ("0.0.0.0/0", OTHER, True, True), ("client", OUT, False, False),
                          ("fd00::/64", "2001:db8::1", True, False)])
        self.assertEqual(got["flows"], [("000000c1 " + OUT, OUT, 700), ("000000c2 " + OUT, OUT, 50), ("000000c4 2001:db8::1", "2001:db8::1", 8)])
        self.assertNotIn("secreta", repr(got))
        self.assertEqual(self.asked, [(21, 6), (18, 6)])

    def test_nothing_is_asked_without_it(self):
        self.assertEqual(tunnels.ipsec(), [])
        self.assertEqual(self.asked, [(21, 6)])                              # sin políticas, tampoco por las asociaciones
        with mock.patch.object(tunnels, "_ipsec_there", lambda: False):
            self.assertEqual(tunnels.ipsec(), [])
        self.assertEqual(len(self.asked), 1)

    def test_with_its_interface_or_without(self):
        self.policies = [policy("192.168.5.0/24", OUT, if_id=42), policy("192.168.6.0/24", OTHER), policy("192.168.7.0/24", "198.51.100.1"),
                         policy("192.168.8.0/24", OTHER, if_id=43)]
        self.sas = [sa(OUT, 1, 700, if_id=42), sa(OTHER, 2, 60), sa("198.51.100.1", 3, 5)]
        here = [{"index": 5, "name": "xfrm0", "kind": "xfrm", "remote": None, "if_id": 42}, {"index": 6, "name": "vti1", "kind": "vti", "remote": "198.51.100.1", "if_id": 0}]
        with mock.patch.object(tunnels, "links", lambda: here), mock.patch.object(tunnels, "_sent_by", lambda index: 5):
            got = {t["name"]: ([p["key"] for p in t["peers"]], [f[1:] for f in t["flows"]]) for t in tunnels._look()}
        self.assertEqual(got, {"xfrm0": (["192.168.5.0/24"], [(OUT, 700)]), "vti1": ([], []), "ipsec": (["192.168.6.0/24"], [(OTHER, 60)]),
                               "ipsec43": (["192.168.8.0/24"], [])})

    def test_what_an_interface_sent(self):
        with mock.patch.object(tunnels, "links", lambda: [{"index": i, "name": f"gre{i}", "kind": "gre", "remote": r, "if_id": 0}
                                                          for i, r in ((1, OUT), (2, IN), (3, None), (4, OTHER))]), \
                mock.patch.object(tunnels, "_sent_by", lambda index: {1: 900}.get(index)):
            self.assertEqual([t["flows"] for t in tunnels._look()], [[("", OUT, 900)], [], [], []])
        body = struct.pack("=BxHiII", 0, 1, 5, 0, 0) + nla(23, struct.pack("=QQQQ", 1, 2, 3, 4444) + bytes(100))
        with mock.patch.object(nethooks, "_dump", lambda kind, b, one: [(nethooks.RTM_NEWLINK, body)] if one and struct.unpack_from("=i", b, 4)[0] == 5 else []):
            self.assertEqual((tunnels._sent_by(5), tunnels._sent_by(6)), (4444, None))

    def test_the_id_of_its_interface(self):
        with mock.patch.object(nethooks, "_dump", lambda kind, body: [link(5, "xfrm0", "xfrm", nla(1, struct.pack("=I", 2)) + nla(2, struct.pack("=I", 42))),
                                                                       link(6, "gre1", "gre", nla(2, struct.pack("=I", 7)))]):
            self.assertEqual([t["if_id"] for t in tunnels.links()], [42, 0])

    def test_whether_the_kernel_has_it(self):
        head = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n"
        for rows, want in (("0000 0   1  0 0 0 0 2 0 5\n0000 6   0  0 0 0 0 2 0 6\n", True), ("0000 16  6  0 0 0 0 2 0 6\n", False), ("\n", False)):
            with mock.patch("builtins.open", mock.mock_open(read_data=head + rows)):
                self.assertIs(WAS_THERE(), want)
        with mock.patch("builtins.open", side_effect=OSError(2, "x")):
            self.assertIs(WAS_THERE(), False)


class Holders(unittest.TestCase):
    def test_the_program_that_has_it_open(self):
        with tempfile.TemporaryDirectory() as root:
            for pid, comm, fds in ((10, "openvpn", {"5": "/dev/net/tun"}), (11, "bash", {"0": "/dev/null"})):
                for d in ("fd", "fdinfo"):
                    os.makedirs(f"{root}/{pid}/{d}")
                for fd, to in fds.items():
                    os.symlink(to, f"{root}/{pid}/fd/{fd}")
                    with open(f"{root}/{pid}/fdinfo/{fd}", "w", encoding="utf-8") as f:
                        f.write("pos:\t0\nflags:\t0104002\niff:\ttun0\n")
                with open(f"{root}/{pid}/comm", "w", encoding="utf-8") as f:
                    f.write(comm + "\n")
                with open(f"{root}/{pid}/cgroup", "w", encoding="utf-8") as f:
                    f.write(f"0::/system.slice/{comm}.service\n")
            self.addCleanup(tunnels._state.update, {"carriers": {}})
            tunnels._state["carriers"] = {}
            self.assertEqual(tunnels.holders({"tun0", "tun1"}, root), {"tun0": "openvpn"})
            self.assertEqual(tunnels._state["carriers"], {"tun0": ("unit:openvpn.service", 10)})
            self.assertEqual(tunnels.holders({"tun1"}, root), {})


class Case(unittest.TestCase):
    """Con lo que hay en el host y en los contenedores puesto a mano, y la base en memoria."""

    def setUp(self):
        tunnels._state.update(now=None, last={}, family=None)
        self.addCleanup(tunnels._state.update, {"now": None, "last": {}, "family": None})
        self.here, self.inside, self.base, self.noted = [], {}, None, []
        for target, name, new in (
                (tunnels, "_look", self.look), (flowwatch, "spaces", lambda: {ns: i for i, ns in enumerate(self.inside, 100)}),
                (flowwatch, "in_netns", lambda pid, fn: list(self.inside.values())[pid - 100]),
                (containers, "of_pid", lambda pid: {"id": "a" * 12}), (containers, "image_name", lambda box: "shop/web"),
                (baseline, "adopt_items", self.adopt),
                (baseline, "update_items", lambda key, add=(), remove=(): self.base.update(dict.fromkeys(add, 1))),
                (volume, "note", lambda *a: self.noted.append(a)), (tunnels, "holders", lambda names: {"tun0": "openvpn"}),
                (execwatch, "latest_of", lambda names: None)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def look(self):
        if isinstance(self.here, OSError):
            raise self.here
        return [dict(t) for t in self.here]

    def adopt(self, key, items):
        self.assertEqual(key, tunnels.SET)
        self.base = dict.fromkeys(items, 1)

    def turn(self, *here, learning=False):
        self.here = list(here)
        tunnels.scan()
        return tunnels.findings(self.base, learning)

    def accept(self, finding):
        self.base.update(dict.fromkeys(finding["item"].split(" + "), 1))


class Told(Case):
    def test_before_looking_nothing_is_said(self):
        self.assertEqual(tunnels.findings(None), [])
        self.assertIsNone(self.base)

    def test_what_there_is_the_first_time_is_normal(self):
        self.assertEqual(self.turn(tunnel(peers=[peer("AAAA")])), [])
        self.assertEqual(set(self.base), {"wireguard wg0", "wireguard wg0 AAAA"})
        self.assertEqual(self.turn(tunnel(peers=[peer("AAAA")])), [])

    def test_and_while_learning(self):
        self.base = {"gre gre1": 1}
        self.assertEqual(self.turn(tunnel(peers=[peer("AAAA")]), learning=True), [])
        self.assertEqual(set(self.base), {"gre gre1", "wireguard wg0", "wireguard wg0 AAAA"})

    def test_a_new_interface(self):
        self.base = {}
        with mock.patch.object(execwatch, "latest_of", lambda names: {"unit": "wg-quick@wg7.service"} if "ip" in names else None):
            self.turn()
            f, = self.turn(tunnel("wg7", peers=[peer("AAAA", every=True)]))
        self.assertEqual((f["sev"], f["kind"], f["set"], f["item"]), ("med", "net_tunnel", tunnels.SET, "wireguard wg7"))
        for said in ("un túnel nuevo: wg7 (wireguard)", f"{OUT}:51820", "creado por wg-quick@wg7.service"):
            self.assertIn(said, f["detail"])
        self.assertEqual(f["target"]["peers"], [{"key": "AAAA", "endpoint": OUT, "port": 51820}])
        self.accept(f)
        self.assertEqual(self.turn(tunnel("wg7", peers=[peer("AAAA", every=True)])), [])     # con su interfaz se aceptan sus pares

    def test_a_new_peer_of_a_known_one(self):
        self.turn(tunnel(peers=[peer("AAAA")]))
        f, = self.turn(tunnel(peers=[peer("AAAA"), peer("BBBB", OTHER, wide=True)]))
        self.assertEqual(f["item"], "wireguard wg0 BBBB")
        self.assertIn(f"el túnel wg0 (wireguard) habla con una máquina nueva: {OTHER}:51820", f["detail"])
        self.accept(f)
        self.assertEqual(self.turn(tunnel(peers=[peer("AAAA"), peer("BBBB", OTHER, wide=True)])), [])

    def test_one_that_has_not_connected(self):
        self.turn(tunnel(peers=[peer("AAAA")]))
        f, = self.turn(tunnel(peers=[peer("AAAA"), peer("BBBB", None, every=True)]))
        self.assertIn("aún no se ha conectado", f["detail"])

    def test_one_more_client_is_not_said(self):
        self.turn(tunnel(peers=[peer("AAAA")]))
        self.assertEqual(self.turn(tunnel(peers=[peer("AAAA"), peer("BBBB", OTHER)])), [])
        self.assertIn("wireguard wg0 BBBB", self.base)

    def test_nor_the_first_one_of_a_server_with_none(self):
        self.turn(tunnel())
        self.assertEqual(self.turn(tunnel(peers=[peer("AAAA")])), [])

    def test_but_all_of_them_changed_is_another_tunnel(self):
        self.turn(tunnel(peers=[peer("AAAA"), peer("BBBB")]))
        f, = self.turn(tunnel(peers=[peer("CCCC", OTHER)]))
        self.assertEqual(f["item"], "wireguard wg0 CCCC")

    def test_a_cluster_adds_its_own(self):
        self.turn(tunnel(peers=[peer("AAAA", IN)]))
        self.assertEqual(self.turn(tunnel(peers=[peer("AAAA", IN), peer("BBBB", "10.0.0.10", wide=True)])), [])
        self.assertEqual(self.turn(tunnel(peers=[peer("DDDD", "10.0.0.11", wide=True)])), [])

    def test_a_mesh_too_but_never_the_whole_traffic(self):
        mesh = [peer(f"P{i}", f"93.184.216.{i}", wide=True) for i in range(tunnels.MANY_PEERS)]
        self.turn(tunnel(peers=mesh))
        self.assertEqual(self.turn(tunnel(peers=[*mesh, peer("NEW1", OTHER, wide=True)])), [])
        f, = self.turn(tunnel(peers=[*mesh, peer("NEW2", OTHER, every=True)]))
        self.assertEqual(f["item"], "wireguard wg0 NEW2")
        tunnels._state.update(now=None, last={})
        self.base = None
        self.turn(tunnel(peers=mesh[1:]))
        self.assertEqual(len(self.turn(tunnel(peers=[*mesh[1:], peer("NEW1", OTHER, wide=True)]))), 1)

    def test_the_other_end_of_one_without_peers(self):
        self.turn(tunnel("gre1", "gre", remote=OUT))
        self.assertEqual(self.turn(tunnel("gre1", "gre", remote=OUT)), [])
        f, = self.turn(tunnel("gre1", "gre", remote=OTHER))
        self.assertEqual(f["item"], f"gre gre1 {OTHER}")
        self.assertEqual(self.turn(tunnel("gre2", "gre", remote=IN)), [])                    # entre máquinas de la misma red

    def test_a_tun_and_who_has_it_open(self):
        self.base = {}
        self.turn()
        f, = self.turn(tunnel("tun0", "tun"))
        self.assertEqual((f["item"], f["target"]["holder"]), ("tun tun0 openvpn", "openvpn"))
        self.assertIn("abierto por openvpn", f["detail"])

    def test_its_program_started_again_and_the_interface_stayed(self):
        self.addCleanup(tunnels._state.update, {"carriers": {}})
        self.base, asked = {}, []
        with mock.patch.object(tunnels, "holders", lambda names: asked.append(names) or {"tun0": "openvpn"}), \
                mock.patch.object(tunnels.os.path, "exists", lambda p: p == "/proc/8"):
            for pid, times in ((8, 1), (8, 1), (7, 2)):
                self.turn(tunnel("tun0", "tun"))
                tunnels._state["carriers"] = {"tun0": ("unit:openvpn.service", pid)}
                self.assertEqual(len(asked), 1)
            self.turn(tunnel("tun0", "tun"))
        self.assertEqual(len(asked), 2)

    def test_the_policies_of_ipsec(self):
        def ipsec(*ps):
            return tunnel("ipsec", "esp", peers=[{**peer(k, end, wide=k != "client"), "port": 0} for k, end in ps], index=0)
        self.base = {}
        self.turn()
        self.assertEqual(self.turn(ipsec(("10.1.0.0/16", IN))), [])                          # entre máquinas de la misma red
        f, = self.turn(ipsec(("10.1.0.0/16", IN), ("192.168.5.0/24", OUT)))
        self.assertEqual(f["item"], "esp ipsec")
        self.assertTrue(f["detail"].startswith("un túnel nuevo: ipsec (esp) → "), f["detail"])
        self.assertIn(f", {OUT}", f["detail"])
        self.assertNotIn(":0", f["detail"])
        self.accept(f)
        there = [("10.1.0.0/16", IN), ("192.168.5.0/24", OUT)]
        self.assertEqual(self.turn(ipsec(*there)), [])
        self.assertEqual(self.turn(ipsec(*there, ("client", OTHER))), [])                    # un cliente de la VPN
        self.assertEqual(self.turn(ipsec(("10.1.0.0/16", IN), ("192.168.5.0/24", OTHER))), [])       # la misma sede, con otra IP
        f, = self.turn(ipsec(*there, ("192.168.9.0/24", OTHER)))
        self.assertEqual(f["item"], "esp ipsec 192.168.9.0/24")

    def test_a_tun_is_the_same_before_its_program_opens_it(self):
        for known, now in (("tun tun1", "tun1"), ("tun tun0", "tun0"), ("tun tun1 openvpn", "tun1")):
            tunnels._state.update(now=None, last={})
            self.base = {known: 1}
            self.assertEqual(self.turn(tunnel(now, "tun")), [], known)
        tunnels._state.update(now=None, last={})
        self.base = {"tun tun0 sshuttle": 1}
        self.assertEqual(len(self.turn(tunnel("tun0", "tun"))), 1)                           # con otro programa, no

    def test_the_ones_of_virtual_machines_count_as_a_family(self):
        self.turn(tunnel("vnet3", "tun"))
        self.assertEqual(self.turn(tunnel("vnet3", "tun"), tunnel("vnet12", "tun", index=8)), [])

    def test_inside_a_container(self):
        self.base = {}
        self.turn()
        self.inside = {"net:[5]": [tunnel("wg0", peers=[peer("AAAA", every=True)])]}
        f, = self.turn()
        self.assertEqual(f["item"], "wireguard wg0 in shop/web")
        self.assertIn("en el contenedor shop/web", f["detail"])


class Counted(Case):
    def test_what_each_peer_is_sent_goes_to_the_book(self):
        self.turn(tunnel(peers=[peer("AAAA", sent=5000)]))
        self.assertEqual(self.noted, [])                                                     # lo de antes de mirar no cuenta
        self.turn(tunnel(peers=[peer("AAAA", sent=7000), peer("BBBB", IN, sent=50), peer("CCCC", None, sent=9)]))
        self.assertEqual(self.noted, [("tunnel:wg0", "el túnel wg0", OUT, 2000)])
        self.turn(tunnel(peers=[peer("AAAA", sent=7000)]))
        self.assertEqual(len(self.noted), 1)
        self.turn(tunnel(peers=[peer("AAAA", sent=300)]))                                    # se rehízo y empezó de cero
        self.assertEqual(self.noted[-1][-1], 300)

    def test_and_what_an_interface_or_an_association_sent(self):
        many = {**tunnel("ipsec", "esp", index=0), "flows": [("c1 x", OUT, 500), ("c2 x", OUT, 10)]}
        self.turn(tunnel("gre1", "gre", remote=OUT, sent=100), many)
        many["flows"] = [("c2 x", OUT, 15), ("c3 x", OUT, 7), ("c4 y", IN, 99)]               # una caducó y otra la sustituyó
        self.turn(tunnel("gre1", "gre", remote=OUT, sent=350), many)
        self.assertEqual([(n[0], n[2], n[3]) for n in self.noted], [("tunnel:gre1", OUT, 250), ("tunnel:ipsec", OUT, 5), ("tunnel:ipsec", OUT, 7)])

    def test_a_container_that_does_not_answer_does_not_start_again(self):
        self.inside = {"net:[5]": [tunnel(peers=[peer("AAAA", sent=5000)])]}
        self.turn()
        self.inside = {"net:[5]": None}
        self.turn()
        self.inside = {"net:[5]": [tunnel(peers=[peer("AAAA", sent=5100)])]}
        self.turn()
        self.assertEqual([n[-1] for n in self.noted], [100])

    def test_nor_the_host(self):
        self.turn(tunnel(peers=[peer("AAAA", sent=5000)]))
        self.here = OSError(5, "x")
        with mock.patch.object(tunnels.vitals, "swallowed") as told:
            tunnels.scan()
        told.assert_called_once()
        self.turn(tunnel(peers=[peer("AAAA", sent=5001)]))
        self.assertEqual([n[-1] for n in self.noted], [1])


class Around(unittest.TestCase):
    def test_the_book_takes_it_with_its_name(self):
        from arx.modules import egressbook
        table: dict = {}
        with mock.patch.object(egressbook, "part", lambda name: table), \
                mock.patch.object(volume, "_state", {**volume._state, "acc": {}, "labels": {}}):
            volume.note("tunnel:wg0", "el túnel wg0", OUT, 100)
            volume.note("tunnel:wg0", "el túnel wg0", OUT, 50)
            who = volume._fold(1_700_000_000.0, None, None)
        w = who["tunnel:wg0|ip"]
        self.assertEqual((w["who"], w["label"], w["uid"], w["user"]), ("tunnel:wg0", "el túnel wg0", None, None))
        self.assertEqual(list(table["tunnel:wg0|ip"]["h"].values()), [150])

    def test_the_last_command_of_a_service_that_makes_interfaces(self):
        with mock.patch.dict(execwatch._recent, clear=True), mock.patch.object(execwatch.time, "monotonic", lambda: 1000.0):
            execwatch._recent.update({(1, 1): (900.0, {"exe": "/usr/sbin/ip", "unit": "a.service"}),
                                      (2, 1): (950.0, {"exe": "/usr/bin/wg", "unit": "b.service"}),
                                      (3, 1): (990.0, {"exe": "/usr/bin/cat", "unit": "c.service"})})
            self.assertEqual(execwatch.latest_of({"ip", "wg"})["unit"], "b.service")
            self.assertEqual(execwatch.latest_of({"ip"})["unit"], "a.service")
            self.assertIsNone(execwatch.latest_of({"nmcli"}))
            execwatch._recent[(1, 1)] = (1000.0 - execwatch.RECENT_TTL_S - 1, {"exe": "/usr/sbin/ip"})
            self.assertIsNone(execwatch.latest_of({"ip"}))

    def test_the_processes_are_walked_once_a_minute(self):
        walks = []
        with mock.patch.dict(flowwatch._spaces, {"at": -1e18, "got": {}}), \
                mock.patch.object(flowwatch.os, "geteuid", lambda: 0, create=True), \
                mock.patch.object(flowwatch, "netns_targets", lambda: walks.append(1) or {"net:[5]": 7}):
            self.assertEqual(flowwatch.spaces(0), {"net:[5]": 7})
            self.assertEqual(flowwatch.spaces(), {"net:[5]": 7})
            self.assertEqual(len(walks), 1)
            flowwatch.spaces(-1)
            self.assertEqual(len(walks), 2)

    def test_netcover_looks_and_says(self):
        with open(netcover.__file__, encoding="utf-8", newline="\n") as f:
            code = f.read()
        self.assertIn("tunnels.scan()", code.split("def _listen(", 1)[1].split("\ndef ", 1)[0])
        self.assertIn("tunnels.findings(sets.get(tunnels.SET), learning)", code)
        self.assertIn(tunnels.SET, baseline.GROUPED_SETS)


if __name__ == "__main__":
    unittest.main()

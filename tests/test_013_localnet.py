"""Arx 0.1.3 · localnet: la pasarela, quién reparte las direcciones y las interfaces que lo escuchan todo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import baseline, boxnet, localnet, nethooks, sensors  # noqa: E402

SEALED = {"meta": {"sealed": True}}
A, B, C = "52:54:00:00:00:01", "52:54:00:00:00:02", "52:54:00:00:00:03"
VRRP = "00:00:5e:00:01:0a"


def attr(kind, data):
    return struct.pack("=HH", 4 + len(data), kind) + data + b"\0" * (-len(data) % 4)


class Red(unittest.TestCase):
    """Una red de mentira: enlaces, vecinos, pasarelas y arriendos se cambian entre barridos."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        localnet.reset()
        self.addCleanup(localnet.reset)
        self.known = None
        self.links = {2: self.link("eth0")}
        self.near = []
        self.gws = [("eth0", "10.0.0.1", False)]
        self.leases = []
        self.now = time.time()
        self.cloud = self.wifi = False
        base = os.path.join(self.dir, "base")
        os.mkdir(base)

        def adopt(_key, items):
            self.known = dict.fromkeys(items, 1)

        def update(_key, add=(), remove=()):
            for i in remove:
                self.known.pop(i, None)
            self.known.update(dict.fromkeys(add, 1))
        for obj, name, new in (
                (sensors, "_is_root", lambda: True), (localnet, "links", lambda: self.links), (localnet, "neighbours", lambda: self.near),
                (localnet, "gateways", lambda: self.gws), (localnet, "leases", lambda _n: self.leases),
                (localnet, "in_cloud", lambda: self.cloud), (localnet, "_wireless", lambda _i: self.wifi),
                (baseline, "adopt_items", adopt), (baseline, "update_items", update),
                (localnet.time, "time", lambda: self.now), (config, "state_dir", lambda: __import__("pathlib").Path(base))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def link(name, kind="", master=0, over=0, promisc=False, turns=1):
        return {"name": name, "kind": kind, "master": master, "over": over, "up": True, "turns": turns, "promisc": promisc}

    def look(self, *macs, ip="10.0.0.1", step=30, base=SEALED):
        self.now += step
        if macs:
            self.near = [(2, ip, m, 5.0) for m in macs]
        return [(f["kind"], f["sev"]) for f in localnet.sweep(base, {localnet.SET: None if self.known is None else dict(self.known)})]

    @staticmethod
    def lease(server, gw="10.0.0.1", dns="10.0.0.1", net="255.255.255.0", addr="10.0.0.7", at=0.0):
        return localnet._lease("eth0", server, addr, net, gw, dns, at)


class LaPasarela(Red):
    def test_a_new_router_is_said_once(self):
        self.assertEqual(self.look(A), [])
        self.assertEqual(self.look(A), [])
        self.assertEqual(self.look(B), [("gateway_changed", "med")])
        for _ in range(4):
            self.assertEqual(self.look(B), [])

    def test_a_pair_that_moves_the_address_once_and_back(self):
        self.look(A)
        self.assertEqual(self.look(B), [("gateway_changed", "med")])
        self.assertEqual(self.look(A), [])
        self.assertEqual(self.look(A, step=7200), [])

    def test_a_pair_that_takes_over_for_hours(self):
        self.look(A)
        self.assertEqual(self.look(B, step=3600), [("gateway_changed", "med")])
        for m in (A, B, A, B, A, B):
            self.assertEqual(self.look(m, step=3600), [])
        self.assertIn("gw|eth0|10.0.0.1|" + B, self.known)

    def test_a_pair_that_takes_over_in_seconds(self):
        self.look(A)
        self.look(B)
        got = [self.look(m) for m in (A, B, A)]
        self.assertEqual(got[-1], [("gateway_contested", "high")])

    def test_an_interface_that_is_gone_is_forgotten(self):
        self.look(A)
        self.assertEqual(list(localnet._book()["gw"]), ["gw|eth0|10.0.0.1"])
        self.links, self.gws, self.near = {3: self.link("ens18")}, [], []
        self.look()
        self.assertEqual(localnet._book()["gw"], {})

    def test_the_lease_of_an_interface_that_comes_back(self):
        for away, want in ((3600, [("dhcp_changed", "med")]), (25 * 3600, [])):
            localnet._state["book"], self.known = None, {"dhcp|eth0|10.0.0.1": {}}
            links, near = dict(self.links), self.near
            with mock.patch.object(localnet, "leases", lambda names: self.given):
                self.given = [self.lease("10.0.0.1")]
                self.look()
                self.given, self.links = [], {3: self.link("ens18")}
                self.look()
                self.look(step=away)
                self.assertEqual("eth0" in localnet._book()["dhcp"], bool(want))
                self.given, self.links, self.near = [self.lease("10.0.0.9", gw="10.0.0.9")], links, near
                self.assertEqual(self.look(), want)
                self.assertEqual(localnet._book()["away"], {})

    def test_two_that_were_there_while_learning_may_alternate(self):
        learning = {"meta": {}}
        for m in (A, B, A, B):
            self.assertEqual(self.look(m, base=learning), [])
        for m in (A, B, A, B, A, B):
            self.assertEqual(self.look(m), [])

    def test_virtual_addresses_are_shared_by_design(self):
        self.look(A)
        for m in (VRRP, A, VRRP, "00:00:0c:07:ac:01", "00:07:b4:00:01:01", A, VRRP):
            self.assertEqual(self.look(m), [])

    def test_another_interface_or_another_network_starts_again(self):
        self.look(A)
        self.gws = [("eth0", "192.168.1.1", False)]
        self.assertEqual(self.look(B, ip="192.168.1.1"), [])
        self.links[2] = self.link("ens18")
        self.gws = [("ens18", "10.0.0.1", False)]
        self.assertEqual(self.look(C), [])

    def test_a_cloud_does_not_count(self):
        self.look(A)
        self.cloud = True
        for m in (B, A, C, B, A):
            self.assertEqual(self.look(m), [])

    def test_a_wireless_that_joined_elsewhere(self):
        self.wifi = True
        self.look(A)
        self.links[2] = self.link("eth0", turns=3)
        self.assertEqual(self.look(B), [])
        self.assertEqual(self.look(B), [])

    def test_a_container_bridge_is_not_looked_at(self):
        self.gws = [("docker0", "10.0.0.1", False)]
        self.links[2] = self.link("docker0", "bridge")
        self.look(A)
        self.assertEqual(self.look(B), [])

    def test_a_table_without_the_gateway_says_nothing(self):
        self.look(A)
        self.near = []
        self.assertEqual(self.look(), [])
        self.assertEqual(self.look(A), [])

    def test_the_text_says_what_and_who(self):
        self.look(A)
        self.now += 30
        self.near = [(2, "10.0.0.1", B, 1.0), (2, "10.0.0.9", B, 1.0)]
        f = localnet.sweep(SEALED, {localnet.SET: dict(self.known)})[0]
        self.assertIn(A, f["detail"])
        self.assertIn("10.0.0.9", f["detail"])
        self.assertIn("la pasarela 10.0.0.1 de eth0", f["detail"])


class QuienReparte(Red):
    def setUp(self):
        super().setUp()
        self.leases = [self.lease("10.0.0.1")]
        self.look(A)

    def test_renewing_says_nothing(self):
        for _ in range(3):
            self.leases = [self.lease("10.0.0.1", at=self.now)]
            self.assertEqual(self.look(A), [])

    def test_the_other_of_a_pair_that_gives_the_same(self):
        self.leases = [self.lease("10.0.0.2")]
        self.assertEqual(self.look(A), [])

    def test_a_new_router_that_also_gives_the_addresses(self):
        self.leases = [self.lease("10.0.0.254", gw="10.0.0.254", dns="10.0.0.254", at=self.now)]
        self.gws = [("eth0", "10.0.0.254", False)]
        self.assertEqual(self.look(B, ip="10.0.0.254"), [("dhcp_changed", "med")])
        for _ in range(3):
            self.assertEqual(self.look(B, ip="10.0.0.254", step=600), [])

    def new_router(self, *more):
        self.leases = [self.lease("10.0.0.254", gw="10.0.0.254", dns="10.0.0.254", at=self.now)]
        self.gws = [("eth0", "10.0.0.254", False)]
        self.now += 900
        self.near = [(2, "10.0.0.1", A, 2.0), (2, "10.0.0.254", B, 2.0), *more]

    def test_the_old_router_is_still_on(self):
        self.new_router()
        self.assertEqual(self.look(), [("dhcp_changed", "med")])
        for _ in range(3):
            self.assertEqual(self.look(), [("dhcp_rogue", "med")])
        self.known["dhcp|eth0|10.0.0.254"] = 1
        self.assertEqual(self.look(), [])

    def test_the_same_router_with_another_address(self):
        self.new_router()
        self.near = [(2, "10.0.0.1", A, 2.0), (2, "10.0.0.254", A, 2.0)]
        self.look()
        self.assertEqual(self.look(), [])

    def test_the_new_gateway_is_another_machine_of_the_network(self):
        self.new_router((2, "10.0.0.33", B, 2.0))
        self.look()
        self.assertEqual(self.look(), [("dhcp_rogue", "high")])

    def test_two_servers_by_turns(self):
        self.new_router()
        self.look()
        new, old = self.leases, [self.lease("10.0.0.1", at=self.now)]
        self.leases = old
        self.assertEqual(self.look(), [])
        self.leases = [dict(new[0], at=self.now)]
        self.assertEqual(self.look(), [("dhcp_rogue", "med")])
        self.assertEqual(self.look(step=900), [("dhcp_rogue", "high")])

    def test_moving_to_another_network_is_only_noted(self):
        self.leases = [self.lease("192.168.1.1", gw="192.168.1.1", dns="192.168.1.1", addr="192.168.1.7", at=self.now)]
        self.gws = [("eth0", "192.168.1.1", False)]
        self.assertEqual(self.look(B, ip="192.168.1.1"), [("dhcp_changed", "low")])
        self.assertEqual(self.look(B, ip="192.168.1.1"), [])


class LosArriendos(unittest.TestCase):
    def test_networkd_and_networkmanager(self):
        le = localnet._keyed("# This is private data. Do not parse.\nADDRESS=10.0.0.7\nNETMASK=255.255.255.0\nROUTER=10.0.0.1\n"
                             "SERVER_ADDRESS=10.0.0.2\nDNS=10.0.0.3 10.0.0.4\n", "eth0", 5.0)
        self.assertEqual(le, {"iface": "eth0", "server": "10.0.0.2", "net": "10.0.0.0/24", "gw": ["10.0.0.1"],
                              "dns": ["10.0.0.3", "10.0.0.4"], "at": 5.0})

    def test_dhclient_keeps_the_last_of_each_interface(self):
        block = ('lease {{\n  interface "eth0";\n  fixed-address 10.0.0.7;\n  option subnet-mask 255.255.255.0;\n  option routers 10.0.0.1;\n'
                 "  option domain-name-servers 10.0.0.3,10.0.0.4;\n  option dhcp-server-identifier {};\n  renew 1 2026/01/01 00:00:00;\n}}\n")
        got = localnet._blocks(block.format("10.0.0.1") + block.format("10.0.0.2"), 1.0)
        self.assertEqual([(g["server"], g["dns"]) for g in got], [("10.0.0.2", ["10.0.0.3", "10.0.0.4"])])

    def test_dhcpcd_keeps_the_answer_itself(self):
        ip = socket.inet_aton
        raw = bytes(16) + ip("10.0.0.7") + bytes(216) + b"\x63\x82\x53\x63" + b"\x35\x01\x05" + b"\x36\x04" + ip("10.0.0.2") + \
            b"\x01\x04" + ip("255.255.255.0") + b"\x03\x04" + ip("10.0.0.1") + b"\x06\x08" + ip("10.0.0.3") + ip("10.0.0.4") + b"\xff"
        le = localnet._packet(raw, "eth0", 1.0)
        self.assertEqual((le["server"], le["net"], le["gw"], le["dns"]), ("10.0.0.2", "10.0.0.0/24", ["10.0.0.1"], ["10.0.0.3", "10.0.0.4"]))
        self.assertIsNone(localnet._packet(raw[:100], "eth0", 1.0))
        localnet._packet(raw[:-7], "eth0", 1.0)      # cortado a medias: no lanza

    def test_files_are_read_again_only_when_they_change(self):
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top)
        self.addCleanup(localnet.reset)
        localnet.reset()
        path = os.path.join(top, "2")
        with open(path, "w", newline="\n") as f:
            f.write("ADDRESS=10.0.0.7\nNETMASK=255.255.255.0\nSERVER_ADDRESS=10.0.0.2\n")
        with mock.patch.object(localnet, "_NETWORKD", top), mock.patch.object(localnet, "_LEASE_DIRS", ()):
            self.assertEqual(localnet.leases({2: "eth0"})[0]["server"], "10.0.0.2")
            with mock.patch.object(localnet, "_keyed", side_effect=AssertionError):
                self.assertEqual(len(localnet.leases({2: "eth0"})), 1)


class Escuchar(Red):
    def test_bridges_and_virtual_machines_need_it(self):
        self.look(A)
        self.links = {2: self.link("eth0", master=3, promisc=True), 3: self.link("br0", "bridge", promisc=True),
                      4: self.link("vethab", "veth", promisc=True), 5: self.link("eth1", promisc=True), 6: self.link("mac0", "macvtap", over=5)}
        self.assertEqual(self.look(), [])

    def test_a_vlan_inside_a_bridge(self):
        self.look(A)
        self.links = {2: self.link("eth0", promisc=1), 3: self.link("eth0.10", "vlan", master=4, over=2, promisc=1),
                      4: self.link("vmbr0", "bridge")}
        self.assertEqual(self.look(), [])
        self.links[2]["promisc"] = 2
        self.assertEqual(self.look(), [("iface_promiscuous", "med")])

    def test_a_vlan_that_starts_to_by_itself(self):
        self.look(A)
        self.links = {2: self.link("eth0", promisc=1), 3: self.link("eth0.10", "vlan", over=2, promisc=1)}
        self.assertEqual(self.look(), [("iface_promiscuous", "med")])
        self.assertIn("eth0.10", localnet.sweep(SEALED, {localnet.SET: dict(self.known)})[0]["detail"])

    def test_a_monitor_that_was_there(self):
        self.links[2]["promisc"] = True
        self.look(A)
        self.assertEqual(self.look(A), [])

    def test_an_interface_that_starts_to(self):
        self.look(A)
        self.links[2]["promisc"] = True
        with mock.patch.dict("arx.modules.rawsock._state", {"of": {}}):
            self.assertEqual(self.look(A), [("iface_promiscuous", "med")])
        with mock.patch.dict("arx.modules.rawsock._state", {"of": {9: {"program": "tcpdump"}}}):
            self.assertEqual(self.look(A), [("iface_promiscuous", "low")])


class ElNucleo(unittest.TestCase):
    def test_a_neighbour(self):
        body = struct.pack("=BxxxiHBB", 2, 3, 0x02, 0, 1) + attr(1, socket.inet_aton("10.0.0.1")) + \
            attr(2, bytes.fromhex(A.replace(":", ""))) + attr(3, struct.pack("=IIII", 500, 0, 0, 1))
        self.assertEqual(localnet._neighbour(boxnet.RTM_NEWNEIGH, body), (3, "10.0.0.1", A, 5.0))
        failed = body[:8] + struct.pack("=H", 0x20) + body[10:]
        self.assertIsNone(localnet._neighbour(boxnet.RTM_NEWNEIGH, failed))

    def test_a_link(self):
        body = struct.pack("=BxHiII", 0, 1, 2, 1, 0) + attr(3, b"eth0\0") + attr(35, struct.pack("=I", 4)) + attr(30, struct.pack("=I", 1))
        with mock.patch.object(nethooks, "_dump", return_value=[(16, body)]):
            got = localnet.links()[2]
        self.assertEqual((got["name"], got["up"], got["turns"], got["promisc"]), ("eth0", True, 4, True))

    def test_the_default_routes(self):
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top)
        r4, r6 = os.path.join(top, "4"), os.path.join(top, "6")
        with open(r4, "w", newline="\n") as f:
            f.write("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
                    "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\neth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\n")
        with open(r6, "w", newline="\n") as f:
            f.write("0" * 32 + " 00 " + "0" * 32 + " 00 fe80" + "0" * 27 + "1 00000400 00000001 00000000 00450003     eth0\n")
        self.assertEqual(localnet.gateways(r4, r6), [("eth0", "10.0.0.1", False), ("eth0", "fe80::1", True)])


if __name__ == "__main__":
    unittest.main()

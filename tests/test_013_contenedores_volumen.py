"""Arx 0.1.3 · boxnet y volume: cuánto manda cada contenedor con su propia red, y de cuál es cada cable.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import beacon, boxnet, containers, dnstunnel, egressbook, flowwatch, netcover, nethooks, nftnl, sensorcap, volume  # noqa: E402

OUT, OUT6, GB = "45.10.20.30", "2606:4700::1111", 1 << 30
MAC_A, MAC_B, MAC_VM = "02:42:ac:11:00:02", "02:42:ac:11:00:03", "52:54:00:aa:bb:cc"
NOW = 1_790_000_000.0
DAY = 86400


def nla(kind: int, value: bytes) -> bytes:
    return struct.pack("=HH", 4 + len(value), kind) + value + b"\0" * (-len(value) % 4)


def link(index: int, name: str, kind: str = "", master: int = 0, nsid: int | None = None) -> tuple[int, bytes]:
    return nethooks.RTM_NEWLINK, struct.pack("=BxHiII", 0, 1, index, 0, 0) + nla(3, name.encode() + b"\0") + \
        (nla(10, struct.pack("=I", master)) if master else b"") + (nla(37, struct.pack("=i", nsid)) if nsid is not None else b"") + \
        (nla(18 | 0x8000, nla(1, kind.encode() + b"\0")) if kind else b"")


def neighbour(port: int, mac: str, master: int | None = 3, family: int = 7) -> tuple[int, bytes]:
    return boxnet.RTM_NEWNEIGH, struct.pack("=BxxxiHBB", family, port, 2, 0, 0) + nla(2, bytes.fromhex(mac.replace(":", ""))) + \
        (nla(9, struct.pack("=I", master)) if master is not None else b"")


def element(iif: str, mac: str, dst: str, nbytes: int) -> dict:
    fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
    key = iif.encode().ljust(16, b"\0") + bytes.fromhex(mac.replace(":", "")) + b"\0\0" + socket.inet_pton(fam, dst)
    return {"key": key, "counter": (nbytes, 1)}


HOST = [link(1, "lo"), link(2, "eth0"), link(3, "docker0", "bridge")]
A, B = link(10, "veth1", "veth", 3, 0), link(11, "veth2", "veth", 3, 1)


class Boxes(unittest.TestCase):
    """Un host con sus contenedores, tal como los cuenta el núcleo."""

    def setUp(self):
        boxnet.reset()
        self.addCleanup(boxnet.reset)
        self.links, self.fdb = [*HOST, A, B], [neighbour(10, MAC_A), neighbour(11, MAC_B)]
        self.spaces = {"net:[1]": 101, "net:[2]": 102}
        self.nsid = {101: 0, 102: 1}
        self.owner = {101: ("image:web", "imagen web"), 102: ("image:backup", "imagen backup")}
        self.gone, self.scans = set(), []
        for obj, name, fn in ((nethooks, "_dump", lambda kind, body: self.links if kind == nethooks.RTM_GETLINK else self.fdb),
                              (flowwatch, "spaces", lambda within=90.0: self.scans.append(within) or dict(self.spaces)),
                              (boxnet, "nsid_of", lambda pid: self.nsid.get(pid)), (boxnet, "_owner", lambda pid: self.owner[pid]),
                              (boxnet, "_there", lambda ns, pid: pid not in self.gone)):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)


class Whose(Boxes):
    def test_each_cable_is_of_its_container(self):
        self.assertEqual(boxnet.look(0), ["docker0"])
        self.assertEqual(boxnet.who("docker0", MAC_A, 0), ("image:web", "imagen web"))
        self.assertEqual(boxnet.who("docker0", MAC_B, 0), ("image:backup", "imagen backup"))
        self.assertEqual(boxnet.of_mac(MAC_B), "image:backup")

    def test_an_address_seen_in_two_live_cables_is_of_the_whole_network(self):
        boxnet.look(0)
        self.assertEqual(boxnet.who("docker0", MAC_B, 0)[0], "image:backup")
        self.fdb = [neighbour(10, MAC_A), neighbour(10, MAC_B)]          # el primero manda ahora con la dirección del segundo
        boxnet.look(60)
        self.assertEqual(boxnet.who("docker0", MAC_B, 60), ("network:docker0", "los contenedores de la red docker0"))
        self.assertEqual(boxnet.who("docker0", MAC_A, 60)[0], "image:web")
        for t in range(120, 60 + boxnet.KEEP_S + 120, 60):              # y deja de serlo cuando ya no se ve allí
            boxnet.look(t)
        self.assertEqual(boxnet.who("docker0", MAC_B, t)[0], "image:web")

    def test_an_address_used_again_is_of_who_has_it_now(self):
        boxnet.look(0)
        boxnet.who("docker0", MAC_B, 0)
        self.gone.add(102)
        self.links, self.spaces = [*HOST, A, link(12, "veth3", "veth", 3, 1)], {"net:[1]": 101, "net:[3]": 103}   # y el mismo número
        self.nsid[103], self.owner[103] = 1, ("image:other", "imagen other")
        self.fdb = [neighbour(10, MAC_A), neighbour(12, MAC_B)]
        boxnet.look(60)
        self.assertEqual(boxnet.who("docker0", MAC_B, 60)[0], "image:other")
        self.assertEqual(self.scans[-1], 0)                              # se miraron otra vez todos: uno se había ido

    def test_what_is_known_is_not_asked_again(self):
        asked = []
        with mock.patch.object(boxnet, "_owner", lambda pid: asked.append(pid) or self.owner[pid]):
            boxnet.look(0)
            boxnet.look(60)
        self.assertEqual((asked, self.scans), ([101, 102], [90.0, 90.0]))

    def test_a_container_whose_first_process_left_is_still_known(self):
        boxnet.look(0)
        self.gone.add(101)
        self.spaces["net:[1]"], self.nsid[111], self.owner[111] = 111, 0, ("image:web", "imagen web")
        for t in (60, 120, 180):
            boxnet.look(t)
        self.assertEqual(self.scans, [90.0, 0, 90.0, 90.0])
        self.assertEqual(boxnet.who("docker0", MAC_A, 180)[0], "image:web")

    def test_a_space_that_is_not_known_is_looked_for_once(self):
        self.links.append(link(13, "veth9", "veth", 3, 7))               # sin ningún proceso dentro
        for t in (0, 60, 120):
            boxnet.look(t)
        self.assertEqual(self.scans, [90.0, 0, 90.0, 90.0])
        self.fdb.append(neighbour(13, "02:00:00:00:00:09"))
        boxnet.look(180)
        self.assertEqual(boxnet.who("docker0", "02:00:00:00:00:09", 180)[0], "network:docker0")

    def test_who_left_keeps_what_was_known(self):
        boxnet.look(0)
        boxnet.who("docker0", MAC_B, 0)
        self.links, self.fdb, self.spaces = [*HOST, A], [neighbour(10, MAC_A)], {"net:[1]": 101}
        self.gone.add(102)
        boxnet.look(60)
        self.assertEqual(boxnet.who("docker0", MAC_B, 60)[0], "image:backup")
        self.assertEqual(boxnet.of_mac(MAC_B), "image:backup")
        boxnet.look(boxnet.KEEP_S + 61)
        self.assertEqual(boxnet.who("docker0", MAC_B, boxnet.KEEP_S + 61)[0], "network:docker0")
        self.assertEqual(boxnet.of_mac(MAC_B), f"container:{MAC_B}")

    def test_a_virtual_machine_on_the_same_bridge_is_not_a_container(self):
        self.links = [*HOST[:2], link(3, "vmbr0", "bridge"), A, link(20, "tap100i0", "tun", 3)]
        self.fdb = [neighbour(10, MAC_A), neighbour(20, MAC_VM), neighbour(2, "02:00:00:00:00:01")]
        self.assertEqual(boxnet.look(0), ["vmbr0"])
        self.assertIsNone(boxnet.who("vmbr0", MAC_VM, 0))
        self.assertIsNone(boxnet.who("vmbr0", "02:00:00:00:00:01", 0))
        self.assertEqual(boxnet.of_mac(MAC_VM), f"container:{MAC_VM}")
        self.assertEqual(boxnet.who("vmbr0", MAC_A, 0)[0], "image:web")

    def test_a_cable_without_a_bridge(self):
        self.links = [*HOST[:2], link(10, "cali123", "veth", 0, 0), link(11, "veth2", "veth", 0)]    # el otro, con las dos en el host
        self.fdb = []
        self.assertEqual(boxnet.look(0), ["cali123"])
        self.assertEqual(boxnet.who("cali123", "ee:ee:ee:ee:ee:ee", 0)[0], "image:web")

    def test_under_something_that_is_not_a_bridge(self):
        self.links = [*HOST[:2], link(3, "vrf-a", "vrf"), A]
        self.assertEqual(boxnet.look(0), ["veth1"])

    def test_without_containers(self):
        asked = []
        self.links = HOST[:2]
        with mock.patch.object(boxnet, "neighbours", lambda: asked.append(1) or []):
            self.assertEqual(boxnet.look(0), [])
            self.links = [*HOST, link(4, "br-0123456789ab", "bridge"), link(5, "virbr0", "bridge"), link(6, "br-lan", "bridge"), link(7, "docker9", "dummy")]
            self.assertEqual(boxnet.look(60), ["br-0123456789ab", "docker0"])      # las suyas, también vacías
        self.assertEqual((asked, self.scans), ([], []))
        self.assertEqual(boxnet.who("br-0123456789ab", MAC_A, 60)[0], "network:br-*")   # su nombre cambia al crearla otra vez


class Netlink(unittest.TestCase):
    def test_the_tables_of_the_bridges(self):
        msgs = [neighbour(10, MAC_A), neighbour(2, MAC_B, master=None), neighbour(11, MAC_B, family=2), (99, b"")]
        asked = []
        with mock.patch.object(nethooks, "_dump", lambda kind, body: asked.append((kind, len(body), body[0])) or msgs):
            self.assertEqual(boxnet.neighbours(), [(3, MAC_A, 10)])
        self.assertEqual(asked, [(30, 12, 7)])

    def test_the_number_of_a_space(self):
        def answer(typ, body):
            return struct.pack("=IHHII", 16 + len(body), typ, 0, 1, 0) + body

        for data, want in ((answer(88, bytes(4) + nla(1, struct.pack("=i", 5))), 5), (answer(88, bytes(4) + nla(1, struct.pack("=i", -1))), None),
                           (answer(2, struct.pack("=i", -3) + nla(1, struct.pack("=i", 5))), None), (answer(88, bytes(4)), None), (b"", None)):
            sock = mock.MagicMock()
            sock.__enter__.return_value.recv.return_value = data
            with mock.patch.object(boxnet.socket, "socket", return_value=sock):
                self.assertEqual(boxnet.nsid_of(101), want, data)
            sent = sock.__enter__.return_value.send.call_args[0][0]
            self.assertEqual((len(sent), struct.unpack_from("=IHH", sent), struct.unpack_from("=HHI", sent, 20)), (28, (28, 90, 1), (8, 2, 101)))

    def test_the_owner_is_the_one_the_other_sensors_name(self):
        box = "/system.slice/docker-" + "ab" * 32 + ".scope"
        proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, proc, True)
        os.makedirs(os.path.join(proc, "77"))
        for text, img, want in ((f"1:name=systemd:/x\n0::{box}\n", "nginx", "image:nginx"),
                                ("0::/system.slice/x.service\n", None, "unit:x.service")):
            with open(os.path.join(proc, "77", "cgroup"), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            with mock.patch.object(containers, "PROC_ROOT", proc), mock.patch.object(netcover, "image_of", lambda b, i=img: i):
                self.assertEqual(boxnet._owner(77)[0], want)
        with mock.patch.object(containers, "PROC_ROOT", proc), self.assertRaises(OSError):
            boxnet._owner(78)


class Rules(unittest.TestCase):
    BASE = "table inet arx {\n set beacon_ng4 {\n }\n set beacon_ng6 {\n }\n chain forward {\n }\n}\n"

    def test_only_what_comes_in_from_the_containers_and_goes_to_the_internet(self):
        text = volume.box_rules_text(self.BASE)
        jumps = [ln for ln in text.split("\n") if "jump volumef" in ln]
        self.assertEqual(jumps[0], "add rule inet arx forward iifname @box_if ct direction original meta nfproto ipv4 ip daddr != "
                                   '@beacon_ng4 jump volumef comment "arx-boxvol-1"')
        self.assertEqual((len(jumps), "@beacon_ng6" in jumps[1]), (2, True))
        self.assertIn("add set inet arx volf6 { type ifname . ether_addr . ipv6_addr; flags dynamic, timeout; timeout 30m; size 16384; }", text)
        self.assertIn("add rule inet arx cap_volumef update @cap_volumef_u { ether saddr limit rate over 2/second burst 800 packets }", text)
        self.assertIn("add rule inet arx cap_volumef_n meta nfproto ipv4 update @volf4 { iifname . ether saddr . ip daddr counter }", text)
        key = "iifname . ether saddr . ip daddr"
        self.assertIn(f"add rule inet arx volumef meta nfproto ipv4 {key} @volf4 update @volf4 {{ {key} counter }} return", text)

    def test_once(self):
        there = self.BASE.replace(" chain forward {\n", " chain cap_volumef {\n }\n chain cap_volumef_n {\n }\n chain forward {\n" + "".join(
            f'  iifname @box_if jump volumef comment "arx-boxvol-1" # handle {h}\n' for h in (7, 8)))
        self.assertEqual(volume.box_rules_text(there), "")
        for broken in (there.replace("# handle 8", "").replace("cap_volumef_n", "x"), there.replace("arx-boxvol-1", "arx-boxvol-0"),
                       there.replace("cap_volumef_n", "other")):
            self.assertIn("delete rule inet arx forward handle 7", volume.box_rules_text(broken))
        for missing in ("set beacon_ng4 {", "chain forward {"):
            self.assertEqual(volume.box_rules_text(self.BASE.replace(missing, "x {")), "")


class Counted(Boxes):
    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.sets = {"box_if": [], "volf4": [], "volf6": []}
        self.sent, self.noted = [], []
        volume._state["boxes"] = None
        self.addCleanup(volume._state.update, {"boxes": None})
        sensorcap._state["full"] = {}
        self.addCleanup(sensorcap._state.update, {"full": {}})
        for p in (mock.patch.object(nftnl, "set_elements", lambda name: self.sets[name]),
                  mock.patch.object(volume, "note", lambda *a: self.noted.append(a))):
            p.start()
            self.addCleanup(p.stop)

    def read(self, *elements):
        for name in volume.SETS_BOX:
            self.sets[name] = [e for e in elements if (len(e["key"]) == 40) == name.endswith("6")]
        self.noted = []
        volume.read_boxes(self.sent.append)
        return self.noted

    def test_each_to_its_container(self):
        self.assertEqual(self.read(element("docker0", MAC_A, OUT, 100)), [])                       # lo de antes de este proceso
        self.assertEqual(self.sent, ['add element inet arx box_if { "docker0" }\n'])
        got = self.read(element("docker0", MAC_A, OUT, 160), element("docker0", MAC_B, OUT6, 40))
        self.assertEqual(got, [("image:web", "imagen web", OUT, 60), ("image:backup", "imagen backup", OUT6, 40)])
        self.assertEqual(self.read(element("docker0", MAC_A, OUT, 10)), [("image:web", "imagen web", OUT, 10)])     # caducó y volvió

    def test_the_interfaces_follow_what_there_is(self):
        self.sets["box_if"] = [{"key": b"docker0".ljust(16, b"\0")}, {"key": b"cali9".ljust(16, b"\0")}]
        self.read()
        self.assertEqual(self.sent, ['delete element inet arx box_if { "cali9" }\n'])

    def test_a_machine_that_is_not_a_container_is_not_counted(self):
        self.links.append(link(20, "tap0", "tun", 3))
        self.fdb.append(neighbour(20, MAC_VM))
        self.read()
        self.assertEqual(self.read(element("docker0", MAC_VM, OUT, GB)), [])

    def test_without_the_rules_nothing_is_looked_at(self):
        self.sets["box_if"] = nftnl.ABSENT
        with mock.patch.object(boxnet, "look", side_effect=AssertionError):
            self.assertEqual(self.read(), [])

    def test_the_first_container_of_all_is_counted_whole(self):
        self.links, self.fdb = HOST[:2], []
        self.read()
        self.assertEqual(volume._state["boxes"], {})
        self.links, self.fdb = [*HOST, A], [neighbour(10, MAC_A)]
        self.assertEqual(self.read(element("docker0", MAC_A, OUT, 70)), [("image:web", "imagen web", OUT, 70)])

    def test_a_set_that_cannot_be_read_changes_nothing(self):
        self.read(element("docker0", MAC_A, OUT, 100))
        before = dict(volume._state["boxes"])
        self.sets["volf4"] = None
        with mock.patch.object(nftnl, "set_elements", lambda name: None if name == "volf6" else self.sets["box_if"]):
            volume.read_boxes(self.sent.append)
        self.assertEqual(volume._state["boxes"], before)

    def test_almost_full_says_whose_it_is(self):
        self.read()
        with mock.patch.dict(sensorcap.CAPS, {"volumef": sensorcap.CAPS["volumef"]._replace(size=4)}):
            self.read(*(element("docker0", MAC_B, f"45.10.20.{i}", 1) for i in range(4)))
        self.assertEqual(sensorcap._state["full"]["volumef"], (4, 4, "image:backup"))

    def test_who_goes_over_the_limit_has_its_name(self):
        self.read()
        with mock.patch.object(nftnl, "set_elements", lambda name: [{"key": bytes.fromhex(MAC_A.replace(":", "")) + b"\0\0", "counter": (1, 900)}]):
            self.assertEqual(sensorcap._over_of("volumef"), {"image:web": 900})
        sensorcap._state.update(at=None, told={}, counters={}, who={})
        self.addCleanup(sensorcap._state.update, {"at": None, "told": {}, "counters": {}, "who": {}})
        with mock.patch.object(sensorcap, "usual", lambda *a: False), mock.patch.object(egressbook, "save", lambda *a, **k: True), \
                mock.patch.object(egressbook, "settling", lambda *a: False):
            got = sensorcap.findings(False, now=NOW, counters={"cap_volumef": (0, 900)}, over=lambda name: {"image:web": 900}, force=True)
        self.assertEqual(got[0]["item"], "image:web")


class Judged(unittest.TestCase):
    """Lo de un contenedor o un túnel, con las reglas de siempre y su propia semana para aprender."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {f"ARX_{x}_DIR": os.path.join(d, x.lower()) for x in ("STATE", "CONFIG", "RUN")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"])
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        volume._state.update(last={}, acc={}, judged=0.0, reads=1, waiting={}, labels={})
        self.addCleanup(volume._state.update, {"last": {}, "acc": {}, "judged": 0.0, "reads": 0, "waiting": {}, "labels": {}})
        q = mock.patch.object(dnstunnel, "domain_of", lambda ip, now=None: None)
        q.start()
        self.addCleanup(q.stop)

    def day(self, d: float, sends: dict, learning: bool = False) -> list[dict]:
        out = []
        for h in range(24):
            for who, total in sends.items():
                volume.note(who, f"imagen {who[6:]}", OUT, total // 24)
            now = NOW + (d * 24 + h) * 3600
            out += volume.judge((), None, beacon._Eyes(learning, NOW - DAY, now, subjects={}, guards=beacon._nobody), now=now, force=True)
        return out

    def test_the_first_week_is_what_is_usual(self):
        for d in range(7):
            self.assertEqual(self.day(d, {"image:backup": 40 * GB}), [], d)
        for d in range(7, 20):
            self.assertEqual(self.day(d, {"image:backup": 60 * GB}), [], d)
        got = self.day(20, {"image:backup": 60 * GB, "image:web": 5 * GB})
        self.assertEqual([(f["target"]["principal"], f["sev"], f["kind"]) for f in got], [("image:web", "med", "egress_volume")])
        self.assertIn("imagen web mandó", got[0]["detail"])

    def test_the_week_is_counted_since_arx_counts_it_and_not_since_the_container_came(self):
        self.day(0, {})
        self.assertEqual(self.day(6, {"tunnel:wg0": 3 * GB}), [])
        self.assertEqual(len(self.day(8, {"image:new": 3 * GB})), 1)
        egressbook.save(NOW, force=True)
        egressbook.reset()                                                # y no empieza otra vez con cada arranque
        self.assertEqual(len(self.day(9, {"image:newer": 3 * GB})), 1)

    def test_an_account_has_its_own_learning(self):
        with mock.patch.object(beacon, "principal", lambda *a: ("uid:deploy", "la cuenta deploy", "deploy")):
            out = []
            for h in range(3):
                volume._state["acc"][(1001, None, OUT)] = 3 * GB if not h else 0
                now = NOW + h * 3600
                out += volume.judge((), None, beacon._Eyes(False, NOW - DAY, now, subjects={}, guards=beacon._nobody), now=now, force=True)
        self.assertEqual([f["target"]["principal"] for f in out], ["uid:deploy"])


if __name__ == "__main__":
    unittest.main()

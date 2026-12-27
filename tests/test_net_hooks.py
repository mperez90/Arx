"""0.1.2 · nethooks: lo que actúa sobre la red antes que el cortafuegos (programas XDP y tc, y reglas que se saltan a las demás).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, guard, nethooks as nh, nftnl, rootcheck, selfprotect, tamper  # noqa: E402

LINKS = {1: "lo", 2: "eth0", 7: "veth12ab", 8: "cali99", 9: "ifb0"}


def attr(kind, payload):
    return nftnl._attr(kind, payload if isinstance(payload, bytes) else payload.encode() + b"\0" if isinstance(payload, str) else struct.pack("=I", payload))


def link(index, name, **xdp):
    ids = b"".join(attr(k, v) for k, v in ((2, b"\2"), *((int(k[1:]), v) for k, v in xdp.items())))
    return nh.RTM_NEWLINK, struct.pack("=BxHiII", 0, 1, index, 0, 0) + attr(nh.IFLA_IFNAME, name) + (attr(nh.IFLA_XDP, ids) if xdp else b"")


def tc(kind, index, parent, name, options=b"", handle=0):
    return kind, struct.pack("=BxxxiIII", 0, index, handle, parent, 0) + attr(1, name) + (attr(2, options) if options else b"")


def action(kind, options):
    return attr(2, attr(1, attr(1, kind) + attr(2, options)))


class Kernel(unittest.TestCase):
    """Un núcleo que contesta a los volcados."""

    def setUp(self):
        self.links = [link(i, n) for i, n in LINKS.items()]
        self.qdiscs, self.filters, self.bpf, self.progs = [], {}, {}, {}
        self.asked = []
        self.held = {}
        for p in (mock.patch.object(nh, "_dump", self.dump), mock.patch.object(nh, "links", lambda: list(self.bpf)),
                  mock.patch.object(rootcheck, "bpf_prog_info", lambda i: self.progs.get(i)), mock.patch.object(rootcheck, "bpf_held", lambda *a, **k: self.held),
                  mock.patch.object(rootcheck, "bpf_pinned", lambda *a, **k: {}),       # nada de lo fijado en el servidor de las pruebas
                  mock.patch.object(selfprotect, "arx_bpf_ids", lambda: {90}), mock.patch.dict(nh._now, programs=None, rules=None),
                  mock.patch.dict(nh._ids, clear=True), mock.patch.dict(rootcheck._state, bpf_seen={}, bpf_told=set())):
            p.start()
            self.addCleanup(p.stop)

    def dump(self, kind, body):
        self.asked.append(kind)
        if kind == nh.RTM_GETLINK:
            return self.links
        if kind == nh.RTM_GETQDISC:
            return self.qdiscs
        index, _handle, parent = struct.unpack_from("=iII", body, 4)
        return self.filters.get((index, parent), [])

    def prog(self, number, name):
        self.progs[number] = {"id": number, "name": name}
        return number

    def scan(self, told=()):
        nh.scan(told)
        return nh._now["programs"]


class Programs(Kernel):
    def test_a_server_without_any(self):
        self.qdiscs = [tc(nh.RTM_NEWQDISC, 2, 0xFFFFFFFF, "fq_codel", handle=0x10000), tc(nh.RTM_NEWQDISC, 7, 0xFFFFFFFF, "noqueue")]
        self.assertEqual(self.scan(), {})
        self.assertEqual(self.asked, [nh.RTM_GETLINK, nh.RTM_GETQDISC])

    def test_xdp_by_interface_and_program(self):
        self.links = [link(2, "eth0", _4=self.prog(11, "filtro")), link(7, "veth12ab", _5=self.prog(12, "uno"), _6=self.prog(13, "otro")),
                      link(8, "veth34cd", _4=self.prog(14, "uno")), link(3, "eth1", _4=0)]
        self.assertEqual(self.scan(), {"xdp eth0 filtro": "high", "xdp veth* uno": "high", "xdp veth* otro": "high"})
        self.assertEqual(nh._ids["xdp veth* uno"], {12, 14})

    def test_tc_programs_wherever_they_hang(self):
        self.qdiscs = [tc(nh.RTM_NEWQDISC, 2, 0xFFFFFFF1, "clsact", handle=0xFFFF0000), tc(nh.RTM_NEWQDISC, 7, 0xFFFFFFF1, "ingress", handle=0xFFFF0000),
                       tc(nh.RTM_NEWQDISC, 8, 0xFFFFFFFF, "prio", handle=0x10000), tc(nh.RTM_NEWQDISC, 9, 0xFFFFFFFF, "htb")]
        new = nh.RTM_NEWTFILTER
        self.filters = {(2, nh.INGRESS): [tc(new, 2, nh.INGRESS, "bpf"), tc(new, 2, nh.INGRESS, "bpf", attr(11, self.prog(21, "entra")) + attr(7, "x.o:[a]"))],
                        (2, nh.EGRESS): [tc(new, 2, nh.EGRESS, "bpf", attr(7, "x.o:[sale]")), tc(new, 2, nh.EGRESS, "u32", attr(5, b"\0" * 32))],
                        (7, nh.OLD_INGRESS): [tc(new, 7, nh.OLD_INGRESS, "matchall", action("bpf", attr(6, "nombre") + attr(9, 77)))],
                        (8, 0x10000): [tc(new, 8, 0x10000, "bpf", attr(11, self.prog(22, "raiz")))]}
        self.assertEqual(self.scan(), {"tc-ingress eth0 entra": "high", "tc-egress eth0 x.o:[sale]": "high", "tc-ingress veth* nombre": "high",
                                       "tc-egress cali* raiz": "high"})

    def test_copying_to_another_interface(self):
        def mirred(to):
            return action("mirred", attr(2, struct.pack("=7I", 1, 0, 4, 1, 1, 2, to)))
        self.qdiscs = [tc(nh.RTM_NEWQDISC, 2, 0xFFFFFFF1, "clsact")]
        self.filters = {(2, nh.INGRESS): [tc(nh.RTM_NEWTFILTER, 2, nh.INGRESS, "flower", mirred(7)), tc(nh.RTM_NEWTFILTER, 2, nh.INGRESS, "u32", mirred(9))],
                        (2, nh.EGRESS): [tc(nh.RTM_NEWTFILTER, 2, nh.EGRESS, "matchall", mirred(55))]}
        self.assertEqual(self.scan(), {"tc-ingress-copy eth0 → veth*": "med", "tc-egress-copy eth0 → ?": "med"})     # a ifb0: el ancho de banda

    def test_the_ones_of_a_link_are_the_same(self):
        self.links = [link(2, "eth0", _4=self.prog(11, "filtro"))]
        self.bpf = [("xdp", 2, 11), ("netfilter-output", 0, self.prog(31, "nf\n")), ("tc-egress", 7, 99)]
        self.assertEqual(self.scan(), {"xdp eth0 filtro": "high", "netfilter-output nf\\n": "high", "tc-egress ? ?": "high"})

    def test_not_arx_s_nor_the_ones_already_told(self):
        self.links = [link(2, "eth0", _4=self.prog(90, "arx")), link(7, "veth1", _4=self.prog(41, "malo")), link(8, "cali1", _4=self.prog(42, "x"))]
        self.assertEqual(self.scan(told={41}), {"xdp cali* x": "high"})

    def test_without_an_answer_the_last_one_stays(self):
        self.links = [link(2, "eth0", _4=self.prog(11, "filtro"))]
        self.scan()
        with mock.patch.object(nh, "_dump", side_effect=OSError(1, "x")), mock.patch.object(nh.vitals, "swallowed") as said:
            self.assertEqual(self.scan(), {"xdp eth0 filtro": "high"})
        said.assert_called_once()


class Links(unittest.TestCase):
    def test_the_kernel_s_list(self):
        table = {5: (nh.LINK_XDP, 50, 2, 0), 6: (2, 51, 0, 0), 9: (nh.LINK_TCX, 52, 7, nh.TCX_EGRESS), 10: (nh.LINK_TCX, 53, 7, 46),
                 11: (nh.LINK_NETKIT, 54, 8, 0), 12: (nh.LINK_NETFILTER, 55, 2, 3), 13: (nh.LINK_NETFILTER, 56, 2, 9), 14: None}
        import ctypes
        opened = {}

        def bpf(cmd, a):
            if cmd == nh.BPF_LINK_GET_NEXT_ID:
                after = [i for i in table if i > struct.unpack_from("<I", a, 0)[0]]
                if not after:
                    raise OSError(2, "x")
                struct.pack_into("<I", a, 4, min(after))
                return 0
            if cmd == nh.BPF_LINK_GET_FD_BY_ID:
                if table[(i := struct.unpack_from("<I", a, 0)[0])] is None:
                    raise OSError(1, "x")
                fd = os.open(os.devnull, os.O_RDONLY)
                opened[fd] = i
                return fd
            fd, size, at = struct.unpack_from("<IIQ", a, 0)
            kind, prog, one, two = table[opened.pop(fd)]
            ctypes.memmove(at, struct.pack("<6I", kind, 1, prog, 0, one, two), 24)
            return 0
        with mock.patch.object(rootcheck, "_bpf", bpf):
            self.assertEqual(nh.links(), [("xdp", 2, 50), ("tc-egress", 7, 52), ("tc-ingress", 7, 53), ("netkit", 8, 54), ("netfilter-output", 0, 55),
                                          ("netfilter-9", 0, 56)])
        with mock.patch.object(rootcheck, "_bpf", side_effect=OSError(38, "x")):
            self.assertEqual(nh.links(), [])


def rule(*expr, family="ip", table="raw", chain="PREROUTING"):
    return {"rule": {"family": family, "table": table, "chain": chain, "expr": list(expr)}}


class Rules(Kernel):
    def note(self, *found, conf=None):
        with mock.patch.object(nh, "_flowtable_wanted", lambda: bool(conf)):
            nh.note_rules({"nftables": [{"metainfo": {}}, {"flowtable": {"name": "f"}}, *found]})
        return nh._now["rules"]

    def test_the_ones_that_skip_the_others(self):
        flow = {"flow": {"op": "add", "flowtable": "@f"}}
        self.assertEqual(self.note(rule({"match": {}}, {"accept": None}), rule({"counter": {}}), rule({"log": None}, {"drop": None})), {})
        self.assertEqual(self.note(rule({"match": {}}, {"notrack": None}), rule({"notrack": None}), rule(flow, family="inet", table="f", chain="fwd"),
                                   rule({"fwd": {"dev": "x"}}, family="netdev", table="t", chain="in"), rule({"dup": {"addr": "192.0.2.9"}})),
                         {"notrack ip raw PREROUTING": "med", "flow inet f fwd": "med", "fwd netdev t in": "med", "dup ip raw PREROUTING": "med"})
        self.assertEqual(self.note(rule({"flow": {"op": "delete"}}), rule({"notrack": None}, family="inet", table="arx")), {})

    def test_the_flow_table_firewalld_was_asked_for(self):
        own = rule({"flow": {"op": "add", "flowtable": "@fastpath"}}, family="inet", table="firewalld", chain="filter_FORWARD")
        self.assertEqual(self.note(own, conf=True), {})
        self.assertEqual(self.note(own), {"flow inet firewalld filter_FORWARD": "med"})
        self.assertEqual(self.note({**own, "rule": {**own["rule"], "table": "otra"}}, conf=True), {"flow inet otra filter_FORWARD": "med"})
        path = os.path.join(tempfile.mkdtemp(), "firewalld.conf")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        self.assertFalse(nh._flowtable_wanted(path))
        for text, want in (("NftablesFlowtable=eth0 eth1\n", True), ("# NftablesFlowtable=eth0\n", False), ("NftablesFlowtable=off\n", False),
                           ("NftablesFlowtable=eth0\nNftablesFlowtable=no\n", False)):
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            self.assertIs(nh._flowtable_wanted(path), want, text)

    def test_they_come_from_the_listing_the_firewall_already_makes(self):
        with mock.patch.dict(tamper._fw, snap=None, gen=None, listed_at=-1e9, cost=0.0, sock=None), mock.patch.object(tamper, "_drain_committers"):
            self.assertEqual(tamper.firewall(0.0, lambda: 5, lambda: {"nftables": [rule({"notrack": None})]}), [])
        self.assertEqual(nh._now["rules"], {"notrack ip raw PREROUTING": "med"})


class Told(Kernel):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        p = mock.patch.dict(os.environ, {f"ARX_{x}_DIR": os.path.join(self.dir, x.lower()) for x in ("STATE", "CONFIG", "RUN")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.dir, "state"))
        baseline.save({"sets": {}, "meta": {}})

    def look(self, *programs, learning=False):
        self.links = [link(*x[:2], _4=self.prog(*x[2:])) for x in programs]
        self.scan()
        return nh.findings(baseline.load()["sets"], learning)

    def test_until_it_is_looked_at_nothing_is_said_nor_learned(self):
        self.assertEqual((nh.findings({}), baseline.load()["sets"]), ([], {}))

    def test_what_was_there_is_told_once_and_what_is_new_warns(self):
        old, new = (2, "eth0", 11, "filtro"), (7, "veth1", 12, "nuevo")
        (f,) = self.look(old)
        self.assertEqual((f["sev"], f["kind"], f["target"]), ("info", "firewall_weakened", {"hooks": ["xdp eth0 filtro"]}))
        self.assertEqual(self.look((2, "eth0", 99, "filtro")), [])                        # el mismo, cargado otra vez
        (f,) = self.look(old, new)
        self.assertEqual((f["sev"], f["set"], f["item"]), ("high", "net_hooks_programs", "xdp veth* nuevo"))
        self.assertIn("algo trata la red antes que el cortafuegos: xdp veth* nuevo", f["detail"])
        self.assertTrue(baseline.accept(f["set"], f["item"] + " + xdp eth9 b"))
        self.assertEqual(self.look(old, new, (9, "eth9", 13, "b")), [])

    def test_each_source_is_learned_when_it_is_first_seen(self):
        self.assertEqual(self.look(), [])
        self.assertEqual(baseline.load()["sets"], {"net_hooks_programs": {}})
        nh.note_rules({"nftables": [rule({"notrack": None})]})
        self.assertEqual([f["sev"] for f in self.look()], ["info"])
        nh.note_rules({"nftables": [rule({"notrack": None}), rule({"notrack": None}, chain="OUTPUT")]})
        (f,) = self.look()
        self.assertEqual((f["sev"], f["set"], f["item"]), ("med", "net_hooks_rules", "notrack ip raw OUTPUT"))

    def test_until_the_gate_lists_its_programs_they_are_neither_learned_nor_told(self):
        mine, other = (2, "eth0", 11, "suyo"), (7, "veth1", 12, "ajeno")
        with mock.patch.object(rootcheck, "_gate_loading", return_value=True), mock.patch.object(rootcheck, "_settled", return_value=set()):
            self.assertEqual(self.look(mine), [])
            self.assertEqual(baseline.load()["sets"], {})
            baseline.save({"sets": {"net_hooks_programs": {}}, "meta": {}})
            self.assertEqual(self.look(mine, other), [])
        self.assertEqual(baseline.load()["sets"], {"net_hooks_programs": {}})
        with mock.patch.object(selfprotect, "arx_bpf_ids", lambda: {90, 11}):
            (f,) = self.look(mine, other)
        self.assertEqual((f["sev"], f["item"]), ("high", "xdp veth* ajeno"))

    def test_while_it_learns_it_is_normal(self):
        self.look()
        self.assertEqual([f["sev"] for f in self.look((2, "eth0", 11, "x"), learning=True)], ["info"])
        self.assertEqual(self.look((2, "eth0", 11, "x")), [])

    def test_the_container_network_that_was_there_may_add_its_own(self):
        with mock.patch.object(rootcheck, "_read", lambda p, limit=0: {"70": "cilium-agent\n", "71": "bash\n"}[p.split("/")[-2]]):
            first, more = (2, "eth0", 11, "cil_from_netdev"), (8, "lxc1", 12, "cil_from_container")
            self.look()
            self.held = {12: [70]}
            self.assertEqual([f["sev"] for f in self.look(more)], ["high"])                # no estaba
            baseline.accept("net_hooks_programs", "xdp eth0 cil_from_netdev")
            for held, want in (({}, ["high"]), ({12: [70, 71]}, ["high"]), ({12: [70]}, []), ({}, [])):   # lo pone quien la lleva, y se apunta
                self.held = held
                self.assertEqual([f["sev"] for f in self.look(first, more)], want, held)
            self.held = {13: [70]}
            self.assertEqual([f["sev"] for f in self.look(first, (8, "cali1", 13, "cali_x"))], ["high"])     # de otra red
            self.assertEqual([f["sev"] for f in self.look(first, (8, "cali1", 13, "x"))], ["high"])

    def test_several_are_one_notice(self):
        self.look()
        (f,) = self.look(*((i, f"eth{i}", i, "x") for i in range(10, 16)))
        self.assertTrue(f["detail"].endswith("xdp eth13 x y 2 más"), f["detail"])


class WhenItLooks(Kernel):
    def test_at_the_middle_pace_after_what_each_program_does(self):
        order = []
        with mock.patch.multiple(rootcheck, check_taint=lambda: [], check_hooks=lambda: [], check_processes=lambda: [], check_listeners=lambda: [],
                                 check_born_hidden=lambda: [], _pids=lambda: [], check_bpf=lambda **k: order.append("bpf") or []), \
                mock.patch.dict(rootcheck._state, medium_at=0.0, deep_next=1e12, runs={"light": 0, "medium": 0, "deep": 0}, bpf_told={3}), \
                mock.patch.object(nh, "scan", lambda told, infos=None: order.append(sorted(told))):
            rootcheck.sweep(1e6)
            rootcheck.sweep(1e6 + 30)
        self.assertEqual(order, ["bpf", [3], "bpf"])

    def test_the_ones_told_are_forgotten_when_they_go(self):
        infos = {4: {"type": "xdp", "name": "a", "calls": [1], "id": 4}, 5: {"type": "xdp", "name": "b", "calls": [], "id": 5}}
        with mock.patch.multiple(rootcheck, bpf_prog_ids=lambda: list(infos), bpf_prog_info=infos.get, kallsyms=lambda *a: {"x": 1},
                                 helper_names=lambda calls, syms: ["bpf_probe_write_user"] if calls else []):
            self.assertEqual(len(rootcheck.check_bpf(held=False)), 1)
            self.assertEqual(rootcheck._state["bpf_told"], {4})
            rootcheck.check_bpf(held=False)
            self.assertEqual(rootcheck._state["bpf_told"], {4})
            infos.pop(4)
            rootcheck.check_bpf(held=False)
            self.assertEqual(rootcheck._state["bpf_told"], set())

    def test_the_sweep_asks_with_the_base(self):
        asked = []
        with mock.patch.object(nh, "findings", lambda sets, learning: asked.append((sets, learning)) or []), \
                mock.patch.object(guard, "_quietly", lambda fn, default: fn() if "nethooks" in fn.__code__.co_freevars else default), \
                mock.patch.object(guard, "_detectors_010", lambda *a: []), mock.patch.object(guard.vitals, "take_findings", lambda: []), \
                mock.patch.object(guard.hangguard, "take_findings", lambda: []):
            try:
                guard.sweep({"sets": {"a": {}}}, learning=True)
            except Exception:  # noqa: BLE001 - el resto del barrido no va con esta prueba
                pass
        self.assertEqual(asked, [({"a": {}}, True)])


if __name__ == "__main__":
    unittest.main()

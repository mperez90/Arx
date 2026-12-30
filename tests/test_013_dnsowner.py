"""De quién es cada consulta DNS: contenedores, resolutores locales y lo que no se puede saber."""
import contextlib
import base64
import collections
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from arx.modules import boxnet, dnsasked, dnsowner, dnstunnel, netcover  # noqa: E402

NOW = 1_800_000_000.0
RESOLVED, ALICE, ROOT = 991, 1001, 0
WEB = "image:docker.io/library/web"


def name_of(text):
    return b"".join(bytes([len(x)]) + x.encode() for x in text.split(".")) + b"\0"


def udp(body, sport, dport, src="10.0.0.2", dst="10.0.0.1"):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(body), 0, 0, 64, 17, 0, socket.inet_aton(src),
                       socket.inet_aton(dst)) + struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body


def query(name, qid=1, qtype=1, dst="10.0.0.1"):
    return udp(struct.pack("!6H", qid, 0x100, 1, 0, 0, 0) + name_of(name) + struct.pack("!HH", qtype, 1), 40000, 53, dst=dst)


def answer(name, qid=1, rcode=0, alias=None):
    body = struct.pack("!6H", qid, 0x8180 | rcode, 1, 1 if alias else 0, 0, 0) + name_of(name) + struct.pack("!HH", 1, 1)
    if alias:
        body += b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(name_of(alias))) + name_of(alias)
    return udp(body, 53, 40000, src="10.0.0.1", dst="10.0.0.2")


def folder(case):
    d = tempfile.TemporaryDirectory()
    case.addCleanup(d.cleanup)
    return d.name


class Base(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": folder(self), "ARX_STATE_DIR": folder(self)})
        p.start()
        self.addCleanup(p.stop)
        dnsowner.reset()
        for d in (dnstunnel._pairs, dnstunnel._pending, dnstunnel._long, dnstunnel._uidlong):
            d.clear()
        dnstunnel._state["told"].clear()
        dnstunnel._state["long_at"] = 0.0
        users = {RESOLVED: "systemd-resolve", ALICE: "alice", ROOT: "root", 105: "postfix"}
        p = mock.patch.object(dnstunnel, "_user", lambda uid: users.get(uid))
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(dnsowner.reset)
        dnsowner._state.update(forwarders=frozenset({RESOLVED}), clients_ok=True, boxes_ok=True)

    def settle(self, now, ask=None):
        dnsowner._state["pulled"] = float("-inf")
        dnsowner.settle(now, ask or (lambda req: {"ok": True, "events": [], "last": 0, "clients": True, "can_box": True, "boxes": 99}))

    def owners(self):
        return {k[0]: (len(p["names"]), p["n"], p["quiet"]) for k, p in dnstunnel._pairs.items()}

    def found(self, learning=False, known=(), now=NOW + 30):
        return dnstunnel.judge(learning, known, now)


def rules(*lines, extra=""):
    return "table inet arx {\n\tchain dnsq {\n" + "".join(f"\t\t{x}\n" for x in lines) + "\t}\n" + extra + "}\n"


class Managers(Base):
    """Lo que manda el servicio de un gestor de contenedores lo dice la regla, no el momento."""
    DOCKER = "system.slice/docker.service"

    def marked(self, marks, now):
        with mock.patch.object(dnsowner, "_pid_in", lambda path, comm: None):
            dnsowner.marked(marks, now)

    def test_its_queries_are_of_who_asked_or_of_nobody(self):
        self.marked({self.DOCKER: 7}, NOW - 60)
        dnsowner._of_box(WEB, query("a.shop.example", 1), NOW)
        dnsowner.note(0, query("a.shop.example", 2), NOW + 0.1, relay=True)
        dnsowner.note(0, query("b.shop.example", 3), NOW + 0.1, relay=True)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {WEB: (1, 1, False), "unowned:root": (1, 1, True)})

    def test_the_rest_of_root_is_its_own(self):
        self.marked({self.DOCKER: 7}, NOW - 60)
        dnsowner._state.update(also=frozenset({0}), embedded=True, boxes_ok=False, gap=NOW - 1)
        dnsowner.note(0, query("own.shop.example", 1), NOW)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {0: (1, 1, False)})

    def test_a_container_on_the_network_of_the_host_is_who_asked(self):
        self.marked({self.DOCKER: 7}, NOW - 60)
        dnsowner._state.update(also=frozenset({0}), shared=frozenset({0}), checked=NOW + 90)
        for i in range(20):
            packet = query(f"h{i}.shop.example", i)
            dnsowner.note(0, packet, NOW)                        # la regla de salida del host
            dnsowner._of_box(WEB, packet, NOW + 0.1, "gate")     # el gate, en el cgroup del contenedor
        dnsowner.note(0, query("own.other.example", 90), NOW)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {WEB: (20, 20, False), 0: (1, 1, False)})

    def test_with_records_missing_its_account_is_not_the_owner(self):
        self.marked({self.DOCKER: 7}, NOW - 60)
        for i, why in enumerate(({"boxes_ok": False}, {"left_out": 1}, {"lost_from": NOW - 1, "lost_until": NOW + 1})):
            dnsowner._state.update({"shared": frozenset({0}), "boxes_ok": True, "left_out": 0, "lost_until": 0.0, **why})
            held = {"via": 0, "relay": False, "at": NOW, "packet": query("a.shop.example")}
            self.assertEqual(dnsowner._fallback(held), "unowned:root", i)

    def test_while_one_arrives_root_waits_with_any_manager(self):
        for state in ({"woken": True}, {"gap": NOW - 1}):
            dnsowner.reset()
            dnsowner._state.update(state, checked=NOW - 1)
            dnsowner.note(0, query("a.shop.example", 1), NOW)
            self.assertEqual((self.owners(), len(dnsowner._state["wait"])), ({}, 1))
        self.settle(NOW + 8)
        self.assertEqual(self.owners(), {"unowned:root": (1, 1, True)})

    def test_while_the_rules_are_not_up_to_date_nobody_is_blamed(self):
        dnsowner._state.update(also=frozenset({0}), checked=NOW + 90)
        self.marked({self.DOCKER: 7}, NOW)
        self.marked({self.DOCKER: 7}, NOW + 30)
        self.marked({self.DOCKER: 9}, NOW + 60)                  # volvió a arrancar entre medias
        dnsowner.note(0, query("a.shop.example", 1), NOW + 40)
        self.settle(NOW + 62)
        self.assertEqual(self.owners(), {"unowned:root": (1, 1, True)})
        self.assertTrue(dnsowner._marked(NOW + 62))
        self.marked({}, NOW + 70)
        self.assertFalse(dnsowner._marked(NOW + 71))

    def test_only_when_the_running_manager_is_covered(self):
        from arx.modules import containers
        with mock.patch.object(dnsowner, "_pid_in", lambda path, comm: 55 if comm == "dockerd" else None), \
                mock.patch.object(containers, "_cgroup", lambda pid: "0::/user.slice/user-0.slice/session-1.scope\n"):
            dnsowner.marked({self.DOCKER: 7}, NOW)
        self.assertIsNone(dnsowner._state["marks_from"])

    def test_its_rule_goes_first_and_is_said_once(self):
        common, per = dnsowner.relay_plan(rules(), {self.DOCKER: 7}, 9)
        self.assertEqual(common, 'add chain inet arx dnsqf\nflush chain inet arx dnsqf\nadd rule inet arx dnsqf limit rate 100/second burst 200 packets '
                                 'log prefix "arxdnsf:" group 9 return\nadd rule inet arx dnsqf counter name dns_over\n')
        self.assertEqual(per, {self.DOCKER: 'insert rule inet arx dnsq socket cgroupv2 level 2 "system.slice/docker.service" '
                                            'goto dnsqf comment "arxdnsf 7"\n'})
        extra = '\tchain dnsqf {\n\t\tlimit rate 100/second log prefix "arxdnsf:" group 9 return # handle 3\n' \
                '\t\tcounter name "dns_over" # handle 5\n\t}\n'
        have = rules('socket cgroupv2 level 2 "system.slice/docker.service" goto dnsqf comment "arxdnsf 7" # handle 4', extra=extra)
        self.assertEqual(dnsowner.relay_plan(have, {self.DOCKER: 7}, 9), ("", {self.DOCKER: ""}))
        common, per = dnsowner.relay_plan(have, {self.DOCKER: 8}, 9)
        self.assertEqual(common, "delete rule inet arx dnsq handle 4\n")
        self.assertIn('comment "arxdnsf 8"', per[self.DOCKER])
        self.assertEqual(dnsowner.relay_plan("table inet arx {\n}\n", {self.DOCKER: 8}, 9), ("", {}))

    def test_each_service_in_its_own_order(self):
        sent, paths = [], {self.DOCKER: 7, "system.slice/podman.service": 8}

        def nft(text):
            sent.append(text)
            return "podman" not in text
        with mock.patch.dict(netcover._state, {"cgroup": True, "dns": True}), mock.patch.object(netcover, "_known", rules), \
                mock.patch.object(netcover, "_nft_text", nft), mock.patch.object(dnsowner, "relay_paths", lambda: paths), \
                mock.patch.object(dnsowner, "_pid_in", lambda path, comm: None):
            netcover._relay_sync()
            self.assertEqual((len(sent), dnsowner._state["marks"]), (3, {self.DOCKER: 7}))
            del paths["system.slice/podman.service"]
            netcover._relay_sync()                               # al día: no se vuelve a leer ni a escribir
        self.assertEqual(len(sent), 3)

    def test_only_a_service_is_told_apart(self):
        for path, ok in (("system.slice/docker.service", True), ("system.slice/run-r12ab.scope", True),
                         ("user.slice/user-0.slice/session-3.scope", False), ('system.slice/a".service', False), ("", False)):
            self.assertEqual(bool(dnsowner._SERVICE.fullmatch(path)), ok, path)


class Waking(Base):
    BOX = "system.slice/docker-" + "c" * 64 + ".scope"

    def test_without_a_manager_nothing_is_listed(self):
        looks = []
        with mock.patch.object(dnsowner, "_scopes", lambda: looks.append(1) or set()), \
                mock.patch.object(dnsowner, "_watched", lambda: True), mock.patch.object(dnsowner, "DOCKER_SOCK", "/nonexistent"):
            dnsowner._state.update(manager=False)
            self.assertFalse(any(dnsowner.arrived(t, NOW + t) for t in (0.0, 3.0, 6.0, 60.0)))
            self.assertEqual(looks, [])
            dnsowner.born("system.slice/cron.service")
            self.assertFalse(dnsowner._state["woken"])
            dnsowner.born(self.BOX)
            dnsowner.arrived(61.0, NOW + 61)
            self.assertEqual(looks, [1])
            dnsowner.born("system.slice/docker.service")
        self.assertTrue(dnsowner._state["manager"] and dnsowner._state["woken"] and dnsowner._state["relay_due"])

    def test_without_a_manager_nor_warnings_it_looks_each_minute(self):
        looks, here = [], folder(self)
        with mock.patch.object(dnsowner, "_scopes", lambda: looks.append(1) or set()), \
                mock.patch.object(dnsowner, "_watched", lambda: False), mock.patch.object(dnsowner, "DOCKER_SOCK", "/nonexistent"):
            dnsowner._state.update(manager=False)
            with mock.patch.object(dnsowner, "MANAGER_PATHS", ("/nonexistent",)):
                for t in range(0, 121):
                    dnsowner.arrived(float(t), NOW + t)
            self.assertEqual(len(looks), 3)
            self.assertEqual(dnsowner._state["checked"], NOW + 120)
            with mock.patch.object(dnsowner, "MANAGER_PATHS", (here,)):
                dnsowner.arrived(123.0, NOW + 123)
        self.assertEqual(len(looks), 4)

    def test_what_is_missing_is_told_after_the_gate_starts_again(self):
        reply = {"ok": True, "events": [], "last": 500, "clients": True, "can_box": True, "boxes": 0, "lost": 9}
        dnsowner._pull(lambda req: reply, 100.0, NOW)
        dnsowner._pull(lambda req: reply, 105.0, NOW + 5)
        self.assertEqual(dnsowner._state["lost_until"], NOW)
        dnsowner._pull(lambda req: {**reply, "last": 3, "lost": 2}, 110.0, NOW + 10)
        self.assertEqual(dnsowner._state["lost_until"], NOW + 10)

    def test_without_containers_the_gate_is_asked_once(self):
        asked = []
        for i in range(4):
            dnsowner._state["sent"] = None
            self.settle(NOW + i, lambda req: asked.append(req) or {"ok": True, "events": [], "last": 0, "clients": True,
                                                                   "can_box": True, "boxes": 0})
        self.assertEqual(len(asked), 1)

    def test_a_newborn_is_told_before_it_has_processes(self):
        from arx.modules import selfprotect
        with mock.patch.object(dnsowner, "_scopes", lambda: {self.BOX}), \
                mock.patch.object(boxnet, "owner_at", lambda path: (WEB, "web")), \
                mock.patch.object(selfprotect, "_cg_stat", lambda path: mock.Mock(st_ino=77)):
            dnsowner.born(self.BOX)
            self.assertFalse(dnsowner.arrived(0.0, NOW))
        self.assertEqual((dnsowner._state["boxes"], dnsowner._state["ids"]), ({self.BOX: WEB}, {77: WEB}))
        ev = {"cgroup": 77, "at": 0, "uid": 0, "packet": base64.b64encode(query("a.shop.example")).decode()}
        reply = {"ok": True, "events": [ev], "last": 1, "clients": True, "can_box": True, "boxes": 1}
        self.assertEqual(dnsowner.pause(), 1.0)
        self.settle(NOW + 1, lambda req: reply)
        self.assertEqual([k[0] for k in dnstunnel._pairs], [WEB])

    def test_what_both_see_counts_once(self):
        dnsowner._of_box(WEB, query("a.shop.example", 5), NOW, "gate")
        dnsowner._of_box(WEB, query("a.shop.example", 5), NOW + 0.1)
        dnsowner._of_box(WEB, query("a.shop.example", 5), NOW + 9)
        self.assertEqual(self.owners()[WEB][1], 2)

    def test_what_cannot_be_listed_leaves_what_was_known(self):
        with mock.patch.object(dnsowner, "_scopes", lambda: {self.BOX}), mock.patch.object(dnsowner, "_newborn", lambda *a: None):
            dnsowner.arrived(0.0, NOW)
        with mock.patch.object(dnsowner, "_scopes", side_effect=OSError(24, "x")):
            self.assertFalse(dnsowner.arrived(3.0, NOW + 3))
        self.assertEqual(set(dnsowner._state["news"]), {self.BOX})
        self.assertFalse(dnsowner._state["clean"])

    def test_one_that_waits_does_not_hold_the_rest(self):
        dnsowner._state.update(also=frozenset({0}), checked=NOW - 5)
        dnsowner.note(0, query("own.shop.example", 1), NOW)
        dnsowner.note(RESOLVED, query("a.shop.example", 2), NOW + 0.1)
        self.settle(NOW + 2)
        self.assertEqual(list(self.owners()), ["unowned:systemd-resolve"])
        self.assertEqual(len(dnsowner._state["wait"]), 1)

    def test_the_reader_wakes_up(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        dnsowner.bell()
        dnsowner.born(self.BOX)
        self.assertFalse(netcover._wait(a))
        dnsowner._state["woken"] = False
        b.send(b"x")
        self.assertTrue(netcover._wait(a))


class Gate(unittest.TestCase):
    class Ring:
        fd, lost_fd = 5, 6

        def drain(self):
            return []

        def lost(self):
            return 0

    def asked(self):
        x = dnsasked.Asked.__new__(dnsasked.Asked)
        x.lock, x.kept, x.seq, x.links, x.gone = threading.Lock(), collections.deque(), 0, {}, 0
        x.clients, x.progs, x.why, x.fds, x.ring = True, {1: 1}, {}, [], self.Ring()
        return x

    def test_who_was_ahead_gets_everything_and_is_told(self):
        x = self.asked()
        x.seq = 3
        x.kept.extend((i, {"at": 1, "cgroup": 1, "uid": 1, "names": ["a.b"]}) for i in (1, 2, 3))
        got = x.take(500)
        self.assertEqual((len(got["events"]), got["last"], got["lost"]), (3, 3, 1))
        self.assertEqual((x.take(3)["events"], x.take(3)["lost"]), ([], 0))
        x.ring = None
        self.assertFalse(x.take(0)["ok"])

    def test_what_is_attached_is_let_go_first_and_as_a_link(self):
        x = self.asked()
        x.ring.close = lambda: None
        x.disp, x.fds, x.asked, x.links = None, [20, 21, 22], 22, {"a": [30, 31]}
        with mock.patch.object(dnsasked.b, "close_fds") as close:
            x.close()
            x.close()
        self.assertEqual(close.mock_calls, [mock.call([20, 21, 22], links=[30, 31, 22]), mock.call([], links=[])])
        self.assertEqual((x.fds, x.links, x.asked), ([], {}, None))

    def test_the_open_files_can_be_listed_while_they_change(self):
        x = self.asked()

        class Links(dict):
            def values(self):
                got = list(super().values())
                self["new"] = [9]
                return got
        x.links = Links(a=[7], b=[8])
        self.assertEqual(x.own_fds(), [5, 6, 7, 8])


class Delivery(Base):
    def asked(self, refuse=()):
        from arx.modules import dnswatch, netcover
        got, sock = [], mock.Mock()

        def option(level, opt, value):
            if opt in refuse:
                raise PermissionError(1, "x")
            got.append((opt, value))
        sock.setsockopt.side_effect = option
        with mock.patch.object(netcover.socket, "socket", lambda *a: sock), mock.patch.object(dnswatch, "_config", lambda *a: None), \
                mock.patch.object(dnswatch, "NETLINK_NETFILTER", 12), \
                mock.patch.object(netcover.socket, "AF_NETLINK", 16, create=True), \
                mock.patch.object(dnswatch, "_config_checked", lambda *a: None):
            netcover._subscribe()
        return got

    def test_the_queue_does_not_depend_on_the_limit_of_the_system(self):
        self.assertEqual(self.asked(), [(netcover.SO_RCVBUFFORCE, netcover.RCVBUF)])
        self.assertEqual(self.asked({netcover.SO_RCVBUFFORCE}), [(socket.SO_RCVBUF, netcover.RCVBUF)])

    def test_nothing_is_counted_before_what_was_known_is_dropped(self):
        from arx.modules import beacon, imds, response
        self.addCleanup(netcover._state.update, dict(netcover._state))
        self.addCleanup(beacon._state.update, dict(beacon._state))
        order = []
        with mock.patch.object(response, "_nft_setup", lambda: True), mock.patch.object(netcover, "_known", lambda: ""), \
                mock.patch.object(netcover, "_nft_text", lambda text: True), mock.patch.object(imds, "rules_text", lambda *a, **k: ""), \
                mock.patch.object(netcover, "_dns_quiet_sync", lambda **k: None), \
                mock.patch.object(response, "tracking_epoch", lambda: 1), \
                mock.patch.object(dnsowner, "unmarked", lambda: order.append("unmarked") or dnsowner._state.update(relay_due=False)), \
                mock.patch.object(dnstunnel, "rules_text", lambda *a, **k: order.append("rules") or ""):
            netcover.install()
        self.assertEqual(order[:2], ["unmarked", "rules"])
        self.assertTrue(dnsowner._state["relay_due"])

    def test_each_packet_is_delivered_as_it_passes(self):
        from arx.modules import dnsearly, dnswatch, netcover
        asked = []
        with mock.patch.object(netcover.socket, "socket"), mock.patch.object(dnswatch, "_config", lambda *a: None), \
                mock.patch.object(dnswatch, "NETLINK_NETFILTER", 12), \
                mock.patch.object(netcover.socket, "AF_NETLINK", 16, create=True), \
                mock.patch.object(dnswatch, "_config_checked", lambda sock, family, group, attrs: asked.append((group, attrs))):
            netcover._subscribe()
        self.assertEqual(asked, [(netcover.GROUP, dnswatch._attr(dnsearly.NFULA_CFG_QTHRESH, (1).to_bytes(4, "big")))])


class Suffixes(Base):
    NAMES = [f"api{i}.service{i}.com.default.svc.k8s.corp.example" for i in range(60)]

    def test_the_domain_of_the_cluster_is_read_from_this_host(self):
        self.addCleanup(dnstunnel._clusters.update, at=float("-inf"), list=())
        path = os.path.join(folder(self), "config.yaml")
        for i, (text, want) in enumerate((("clusterDNS:\n- 10.96.0.10\nclusterDomain: k8s.corp.example\n", ("k8s.corp.example",)),
                           ('{"clusterDomain": "K8s.corp.example"}', ("k8s.corp.example",)),
                           ('ARGS="--cluster-domain=k8s.corp.example --v=2"', ("k8s.corp.example",)),
                           ("# clusterDomain: other.example\n", ()), ("clusterDomain: \"\"\n", ()))):
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            with mock.patch.object(dnstunnel, "CLUSTER_FILES", (path, path + ".no")):
                self.assertEqual(dnstunnel.cluster_zones(1e9 + 100 * i), want, text)

    def test_names_of_the_cluster_are_ordinary(self):
        with mock.patch.dict(dnstunnel._clusters, {"at": float("inf"), "list": ("k8s.corp.example",)}):
            self.assertTrue(dnstunnel.exempt(self.NAMES[0]))
            self.assertFalse(dnstunnel.exempt("a.default.svc.k8s.other.example"))

    def test_address_lists_asked_by_a_mail_server_are_ordinary(self):
        for name in ("4.3.2.1.ebl.msbl.org", "4.3.2.1.bip.virusfree.cz"):
            self.assertTrue(dnstunnel.exempt(name), name)

    def test_the_suffix_given_to_a_container(self):
        from arx.modules import containers
        self.addCleanup(dnstunnel.box_search, ())
        root, cid = folder(self), "d" * 64
        os.makedirs(os.path.join(root, cid))
        with open(os.path.join(root, cid, "hostconfig.json"), "w", encoding="utf-8", newline="\n") as f:
            f.write('{"DnsSearch": ["corp.example."]}')
        with mock.patch.object(containers, "DOCKER_ROOT", root):
            found = dnsowner._search_of([f"system.slice/docker-{cid}.scope", "system.slice/docker-" + "e" * 64 + ".scope"])
        self.assertEqual(found, {"corp.example"})
        dnstunnel.box_search(found)
        self.assertEqual(dnstunnel.strip_search("www.shop.example.corp.example"), "www.shop.example")


class Resolvers(Base):
    def test_a_query_through_the_stub_belongs_to_who_asked_first(self):
        dnsowner.note(ALICE, query("a.example.com", dst="127.0.0.53"), NOW)
        dnsowner.note(RESOLVED, query("a.example.com", qid=9), NOW + 0.01, quiet=True)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {ALICE: (1, 1, False)})

    def test_what_the_gate_saw_reaches_the_account(self):
        dnsowner.note(RESOLVED, query("b.example.com", qid=9), NOW, quiet=True)
        ev = {"at": 0, "cgroup": 5, "uid": ALICE, "pid": 7, "via": 1, "names": ["B.example.com"]}
        with mock.patch.object(dnsowner.time, "time", lambda: NOW), mock.patch.object(dnsowner.time, "monotonic", lambda: 0.0):
            self.settle(NOW + 2, lambda req: {"ok": True, "events": [ev], "last": 4, "clients": True, "can_box": True, "boxes": 0})
        self.assertEqual(self.owners(), {ALICE: (1, 1, False)})
        self.assertEqual(dnsowner._state["since"], 4)

    def test_nobody_known_is_said_and_never_the_resolver(self):
        dnsowner.note(RESOLVED, query("c.example.com"), NOW, quiet=True)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {"unowned:systemd-resolve": (1, 1, True)})
        self.assertEqual(dnsowner.status()["unowned"], 1)
        self.assertIn("no pudo identificar", dnsowner.described("unowned:systemd-resolve")[2])

    def test_a_query_waits_until_the_gate_has_been_asked(self):
        dnsowner.note(RESOLVED, query("d.example.com"), NOW, quiet=True)
        dnsowner._state.update(pulled=dnsowner.time.monotonic(), pulled_at=NOW + 0.1, sent=[])
        dnsowner.settle(NOW + 1.05, lambda req: self.fail("too soon"))
        self.assertEqual(self.owners(), {})
        self.settle(NOW + 1.2)
        self.assertEqual(list(self.owners()), ["unowned:systemd-resolve"])

    def test_without_the_gate_nothing_waits_for_ever(self):
        dnsowner.note(RESOLVED, query("e.example.com"), NOW, quiet=True)
        self.settle(NOW + 1.1, lambda req: None)
        self.assertEqual(list(self.owners()), ["unowned:systemd-resolve"])
        self.assertIn("gate", dnsowner.status()["why"])

    def test_a_name_asked_piece_by_piece(self):
        dnsowner.note(ALICE, query("x.y.example.com", dst="127.0.0.1"), NOW)
        for i, n in enumerate(("example.com", "y.example.com", "x.y.example.com")):
            dnsowner.note(RESOLVED, query(n, qid=20 + i), NOW + 0.1, quiet=True)
        self.settle(NOW + 2)
        self.assertEqual(list(self.owners()), [ALICE])

    def test_the_target_of_an_alias_stays_with_who_asked(self):
        dnsowner.note(ALICE, query("www.example.com", dst="127.0.0.53"), NOW)
        dnsowner.note(RESOLVED, query("www.example.com", qid=3), NOW, quiet=True)
        dnsowner.note_response(answer("www.example.com", qid=3, alias="e1.cdn-example.net"), NOW + 0.1)
        dnsowner.note(RESOLVED, query("e1.cdn-example.net", qid=4), NOW + 0.2, quiet=True)
        self.settle(NOW + 2)
        self.assertEqual(list(self.owners()), [ALICE])

    def test_an_answer_that_comes_before_the_owner_is_known(self):
        ev = {"at": 0, "cgroup": 5, "uid": ALICE, "pid": 7, "via": 1, "names": ["gone.example.com"]}
        dnsowner.note(RESOLVED, query("gone.example.com", qid=8), NOW, quiet=True)
        dnsowner.note_response(answer("gone.example.com", qid=8, rcode=3), NOW + 0.1)
        with mock.patch.object(dnsowner.time, "time", lambda: NOW), mock.patch.object(dnsowner.time, "monotonic", lambda: 0.0):
            self.settle(NOW + 2, lambda req: {"ok": True, "events": [ev], "last": 1, "clients": True, "can_box": True, "boxes": 0})
        self.assertEqual(dnstunnel._pairs[(ALICE, "example.com")]["nx"], 1)

    def test_root_answers_for_itself_unless_it_forwards(self):
        dnsowner._state["also"] = frozenset({ROOT})
        dnsowner.note(ROOT, query("f.example.com"), NOW)
        self.settle(NOW + 2)
        self.assertEqual(list(self.owners()), [ROOT])
        dnsowner._state["root_forwards"] = True
        dnsowner.note(ROOT, query("g.example.com"), NOW + 3)
        self.settle(NOW + 5)
        self.assertIn("unowned:root", self.owners())

    def test_the_memory_is_bounded(self):
        for i in range(dnsowner.NAMES_MAX + 500):
            dnsowner.remember(f"n{i}.example.com", ALICE, NOW, True)
        for i in range(dnsowner.WAIT_MAX + 50):
            dnsowner.note(RESOLVED, query(f"w{i}.example.com", qid=i), NOW, quiet=True)
        self.assertLessEqual(len(dnsowner._state["asked"]), dnsowner.NAMES_MAX)
        self.assertEqual(len(dnsowner._state["wait"]), dnsowner.WAIT_MAX)


class Containers(Base):
    def setUp(self):
        super().setUp()
        self.links = {4: {"name": "docker0", "kind": "bridge", "nsid": None, "master": None}}
        for p in (mock.patch.dict(boxnet._state, {"links": self.links}),
                  mock.patch.object(boxnet, "who", lambda iif, mac: (WEB, "web") if mac == "02:42:ac:11:00:02" else None)):
            p.start()
            self.addCleanup(p.stop)

    def test_from_the_message_to_the_container(self):
        def attr(t, v):
            raw = struct.pack("=HH", 4 + len(v), t) + v
            return raw + b"\0" * ((-len(raw)) % 4)
        for mac, want in (("0242ac110002", [WEB]), ("525400000001", [])):
            self.setUp()
            body = struct.pack("=BBH", 2, 0, 0) + attr(10, dnsowner.PREFIX_BOX.encode() + b"\0") + attr(4, struct.pack("!I", 4)) + \
                attr(8, struct.pack("!HH", 6, 0) + bytes.fromhex(mac) + b"\0\0") + attr(9, query("a.example.com"))
            netcover.dispatch(netcover.packets(struct.pack("=IHHII", 16 + len(body), 4 << 8, 0, 0, 0) + body), NOW)
            self.assertEqual(list(self.owners()), want)

    def test_its_addresses_are_not_adopted_as_this_host_s(self):
        before = dnstunnel._state["responses"]
        dnsowner._of_box(WEB, query("a.example.com", qid=6), NOW)
        dnsowner.note_answer(answer("a.example.com", qid=6, rcode=3))
        self.assertEqual((dnstunnel._pairs[(WEB, "example.com")]["nx"], dnstunnel._state["responses"]), (1, before))

    def test_the_daemon_that_forwards_it_does_not_count_it_again(self):
        dnsowner._state.update(also=frozenset({ROOT}), embedded=True)
        dnsowner._of_box(WEB, query("a.example.com"), NOW)
        dnsowner.note(ROOT, query("a.example.com", qid=77), NOW + 0.01)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {WEB: (1, 1, False)})

    def test_the_answer_counts_for_the_container_and_for_the_daemon(self):
        dnsowner._state.update(also=frozenset({ROOT}), embedded=True)
        dnsowner._of_box(WEB, query("x.shop.example", 9), NOW)
        dnsowner.note(ROOT, query("x.shop.example", 9), NOW + .01)
        dnsowner.note_answer(answer("x.shop.example", 9, 3))
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {WEB: (1, 1, False)})
        self.assertEqual([(p["answered"], p["nx"]) for p in dnstunnel._pairs.values()], [(1, 1)])

    def test_with_records_missing_root_is_not_the_owner(self):
        dnsowner._state.update(also=frozenset({ROOT}), embedded=True, pulled_at=NOW - 1)
        dnsowner.note(ROOT, query("x.shop.example", 9), NOW)
        said = {"ok": True, "events": [], "last": 0, "clients": True, "can_box": True, "boxes": 99, "lost": 4}
        self.settle(NOW + 2, lambda req: said)
        self.assertEqual(self.owners(), {"unowned:root": (1, 1, True)})
        dnsowner.note(ROOT, query("y.other.example", 10), NOW + 20)
        dnsowner._state["pulled_at"] = NOW + 19
        self.settle(NOW + 22, lambda req: said)
        self.assertEqual(self.owners()[ROOT], (1, 1, False))

    def test_a_resolver_in_a_container_is_not_the_owner(self):
        dnsowner._state["relays"] = frozenset({"image:unbound"})
        dnsowner.note(ALICE, query("a.example.com"), NOW)
        dnsowner._of_box("image:unbound", query("a.example.com", qid=5), NOW + 0.01)
        dnsowner._of_box("image:unbound", query("b.example.org", qid=6), NOW + 0.01)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {ALICE: (1, 1, False), "unowned:image:unbound": (1, 1, True)})

    def test_the_finding_names_the_container_and_no_account(self):
        for i in range(60):
            dnsowner._of_box(WEB, query(f"host-{i}.example.com", qid=i, qtype=16), NOW)
        out, _ = self.found()
        self.assertEqual([(f["target"]["user"], f["target"]["uid"], f["target"]["actor"], f["item"]) for f in out],
                         [(None, None, WEB, f"{WEB}|example.com")])
        self.assertTrue(out[0]["detail"].startswith("la imagen de contenedor docker.io/library/web preguntó por 60 nombres"))
        dnstunnel._state["told"].clear()
        self.assertEqual(self.found(known=[f"{WEB}|example.com"])[0], [])

    def test_the_day_of_memory_keeps_the_owner(self):
        for i in range(400):
            dnsowner._of_box(WEB, query(f"service-number-{i}-{i * 7919}.example.com", qid=i), NOW)
        self.assertTrue(dnstunnel.save_long(NOW))
        dnstunnel._long.clear()
        dnstunnel._uidlong.clear()
        dnstunnel.load_long(NOW + 1)
        self.assertIn((WEB, "example.com"), dnstunnel._long)

    def test_rules_once(self):
        table = "table inet arx {\n\tset box_if {\n\t}\n\tchain forward {\n\t}\n}\n"
        text = dnsowner.rules_text(table, 9)
        self.assertIn("add rule inet arx forward iifname @box_if udp dport 53 jump dnsbox", text)
        self.assertIn('counter name dnsbox_kept log prefix "arxdnsb:" group 9', text)
        self.assertIn('log prefix "arxdnsc:" group 9 return\nadd rule inet arx dnsboxr counter name dns_over\n', text)
        self.assertEqual(dnsowner.rules_text("table inet arx {\n}\n", 9), "")
        rules, h = {}, 10
        for line in text.splitlines():
            if "jump" in line:
                chain, rule = line[len("add rule inet arx "):].split(" ", 1)
                rules.setdefault(chain, []).append(f"\t\t{rule} # handle {h}")
                h += 1
        done = "table inet arx {\n\tset box_if {\n\t}\n\tchain dnsbox {\n\t}\n" + "".join(
            f"\tchain {c} {{\n" + "\n".join(r) + "\n\t}\n" for c, r in rules.items()) + "}\n"
        self.assertEqual(dnsowner.rules_text(done, 9), "")
        self.assertIn("delete rule inet arx forward handle 10", dnsowner.rules_text(done.replace("dnsbox-v2", "dnsbox-v1"), 9))


class NewContainers(Base):
    """Una dirección que aún no se conoce: se espera a volver a mirar las redes."""
    MAC = "02:42:ac:11:00:09"

    def setUp(self):
        super().setUp()
        self.known, self.looks = {}, []
        for p in (mock.patch.dict(boxnet._state, {"links": {5: {"name": "docker0", "kind": "bridge", "master": None, "nsid": None}}}),
                  mock.patch.object(boxnet, "who", lambda iif, mac: self.known.get(mac, ("network:docker0", "red"))),
                  mock.patch.object(boxnet, "look", self.look)):
            p.start()
            self.addCleanup(p.stop)

    def look(self):
        self.looks.append(1)
        self.known.update(self.after)

    def test_it_is_told_after_another_look(self):
        self.after = {self.MAC: (WEB, "web")}
        dnsowner.note_box(5, self.MAC, query("a.shop.example", 7), NOW)
        self.assertEqual(self.owners(), {})
        dnsowner.note_answer(answer("a.shop.example", 7, 3))
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {WEB: (1, 1, False)})
        self.assertEqual([p["nx"] for p in dnstunnel._pairs.values()], [1])
        dnsowner.note_box(5, "02:42:ac:11:00:0a", query("b.shop.example", 8), NOW + 3)
        self.settle(NOW + 5)
        self.assertEqual(len(self.looks), 1)                 # no se vuelve a mirar por cada una
        self.assertNotIn("network:docker0", self.owners())   # y mientras no se mire otra vez, se espera
        self.settle(NOW + 10)
        self.assertEqual(self.owners()["network:docker0"], (1, 1, True))

    def test_what_is_not_a_container_is_left_out(self):
        self.after = {self.MAC: None}
        dnsowner.note_box(5, self.MAC, query("a.shop.example", 7), NOW)
        self.settle(NOW + 2)
        self.assertEqual(self.owners(), {})

    def test_a_new_one_is_looked_at_twice(self):
        boxes = {"system.slice/docker-" + "a" * 64 + ".scope"}
        with mock.patch.object(dnsowner, "_scopes", lambda: set(boxes)):
            self.assertEqual([dnsowner.arrived(t) for t in (0.0, 1.0, 2.0, 5.0, 8.0, 60.0)], [True, False, False, True, False, False])
            boxes.add("system.slice/docker-" + "b" * 64 + ".scope")
            self.assertTrue(dnsowner.arrived(63.0))

    def test_while_one_arrives_root_is_not_the_owner(self):
        dnsowner._state.update(also=frozenset({0}), clients_ok=True, boxes_ok=True)
        boxes = set()
        with mock.patch.object(dnsowner, "_scopes", lambda: set(boxes)):
            self.assertFalse(dnsowner.arrived(0.0, NOW))
            dnsowner.note(0, query("own.shop.example", 1), NOW + 1)
            self.settle(NOW + 2.5)
            self.assertEqual(self.owners(), {})                  # aún no se ha mirado si ha llegado alguno
            dnsowner.arrived(3.0, NOW + 3)
            self.settle(NOW + 3)
            self.assertEqual(self.owners(), {0: (1, 1, False)})
            dnsowner.note(0, query("asked.shop.example", 2), NOW + 4)
            boxes.add("system.slice/docker-" + "a" * 64 + ".scope")
            self.assertTrue(dnsowner.arrived(6.0, NOW + 6))
            dnsowner._state.update(embedded=True)
            self.settle(NOW + 6)
            self.assertEqual(self.owners()["unowned:root"], (1, 1, True))
            dnsowner.note(0, query("stub.shop.example", 4, dst="127.0.0.53"), NOW + 7)
            dnsowner.arrived(9.0, NOW + 9)
            self.settle(NOW + 9)
            self.assertEqual(self.owners()["unowned:root"], (2, 2, True))
            self.assertTrue(dnsowner.arrived(12.0, NOW + 12))     # ya se sabe qué pregunta
            self.settle(NOW + 12)
            dnsowner.note(0, query("later.shop.example", 3), NOW + 14)
            dnsowner.arrived(15.0, NOW + 15)
            self.settle(NOW + 15)
        self.assertEqual(self.owners()[0], (2, 2, False))

    def test_one_that_came_and_left_between_two_looks(self):
        dnsowner._state.update(also=frozenset({0}))
        sock = folder(self)
        with mock.patch.object(dnsowner, "_scopes", set), mock.patch.object(dnsowner, "DOCKER_SOCK", sock), \
                mock.patch.object(boxnet, "link_came", side_effect=[False, True, False, OSError(1, "x")]):
            dnsowner.arrived(0.0, NOW)
            dnsowner.note(0, query("asked.shop.example", 2), NOW + 1)
            dnsowner.arrived(3.0, NOW + 3)
            self.settle(NOW + 3)
            self.assertEqual(self.owners(), {"unowned:root": (1, 1, True)})
            dnsowner.arrived(6.0, NOW + 6)                       # ya no hay nada nuevo
            self.settle(NOW + 6)
            dnsowner.note(0, query("own.shop.example", 3), NOW + 8.5)
            dnsowner.arrived(9.0, NOW + 9)                       # sin el aviso, lo demás sigue
            self.settle(NOW + 11)
        self.assertEqual(self.owners()[0], (1, 1, False))

    def test_one_that_left_does_not_leave_the_others_out(self):
        dnsowner._state.update(boxes={"a": WEB, "b": WEB})
        for gone, whole in ((1, True), (0, False)):
            reply = {"ok": True, "events": [], "last": 0, "clients": True, "can_box": True, "boxes": 1, "gone": gone}
            self.settle(NOW, lambda req, reply=reply: reply)
            self.assertEqual(dnsowner._state["boxes_ok"], whole)

    def test_where_each_manager_puts_them(self):
        tree = folder(self)
        own, other = "docker-" + "a" * 64 + ".scope", "libpod-" + "b" * 64 + ".scope"
        want = {f"system.slice/{own}", f"user.slice/user-1001.slice/user@1001.service/user.slice/{other}"}
        for rel in want | {"system.slice/cron.service", "user.slice/user-1001.slice/session-1.scope"}:
            os.makedirs(os.path.join(tree, rel, "inner"))
        from arx.modules import selfprotect

        def entries(path):
            return [(e.name, e.is_dir(), e.inode()) for e in os.scandir(path)]
        with mock.patch.object(selfprotect, "CGROUP_ROOT", tree), mock.patch.object(selfprotect, "_cg_entries", entries), \
                mock.patch.object(selfprotect, "_cg_stat", os.stat):
            self.assertEqual(dnsowner._scopes(), want)
            ids = dnsowner._cgroup_ids(f"system.slice/{own}")
        self.assertEqual(ids, [os.stat(os.path.join(tree, "system.slice", own, x)).st_ino for x in ("", "inner")])


class Ordinary(Base):
    """Lo que pregunta mucho sin esconder nada."""

    def quiet(self, want=()):
        out, _ = self.found()
        self.assertEqual([f["detail"] for f in out], list(want))

    def through(self, owner, names, rcode=0, qtype=1):
        """Pide cada nombre al resolutor local, que lo reenvía."""
        for i, n in enumerate(names):
            at = NOW + i * 0.01
            if isinstance(owner, int):
                dnsowner.note(owner, query(n, qid=i, qtype=qtype, dst="127.0.0.53"), at)
            else:
                dnsowner._of_box(owner, query(n, qid=i, qtype=qtype), at)
            dnsowner.note(RESOLVED, query(n, qid=i + 20000, qtype=qtype), at + 0.001, quiet=True)
            dnsowner.note_response(answer(n, qid=i + 20000, rcode=rcode), at + 0.002)
            dnsowner.note_response(answer(n, qid=i, rcode=rcode), at + 0.003)
        self.settle(NOW + 20)

    def test_a_cdn(self):
        self.through(WEB, [f"d{i * 7919 % 99991:05d}abcdef.cloudfront.net" for i in range(400)])
        self.through(ALICE, [f"e{i}.dscb.akamaiedge.net" for i in range(300)])
        self.quiet()

    def test_block_lists_of_the_mail(self):
        names = [f"{i % 250}.{i % 199}.{i % 97}.{i % 211}.zen.spamhaus.org" for i in range(600)]
        self.through(105, names, rcode=3)
        dnsowner._state["crowd"] = frozenset({WEB})
        self.through(WEB, [n.replace("zen.spamhaus.org", "bl.example.org") for n in names], rcode=3)
        self.quiet()

    def test_an_antivirus_that_asks_by_name(self):
        names = [f"{i:x}.{i * 7919:x}.i.03.s.sophosxl.net" for i in range(400)]
        self.through(ROOT, names, qtype=16)
        self.quiet()

    def test_a_container_that_resolves_a_lot(self):
        self.through(WEB, [f"site{i}.example{i % 300}.com" for i in range(3000)])
        self.quiet()
        self.assertEqual(dnsowner.status()["unowned"], 0)


class Look(unittest.TestCase):
    def test_who_asks_for_others(self):
        from arx.modules import containers, integrity
        dnsowner.reset()
        self.addCleanup(dnsowner.reset)
        root = folder(self)
        cg = "0::/system.slice/docker-" + "a" * 64 + ".scope\n"
        for pid, ns in (("self", 1), ("50", 2)):
            os.makedirs(f"{root}/{pid}/ns")
            os.makedirs(f"{root}/{pid}/net")
            os.symlink(f"net:[{ns}]", f"{root}/{pid}/ns/net")
        with open(f"{root}/50/cgroup", "w", encoding="utf-8") as f:
            f.write(cg)
        head = "  sl  local_address rem_address   st\n"

        def row(addr, port, uid, st="07"):
            return f"  1: {addr}:{port:04X} 00000000:0000 {st} 00000000:00000000 00:00000000 00000000 {uid} 0 1\n"
        os.makedirs(f"{root}/net")
        with open(f"{root}/net/udp", "w", encoding="utf-8") as f:
            f.write(head + row("0100007F", 53, 120) + row("0100007F", 53, 1500) + row("00000000", 68, 77))
        with open(f"{root}/50/net/udp", "w", encoding="utf-8") as f:
            f.write(head + row("0B00007F", 41000, 0))
        account = mock.Mock(pw_name="unbound", pw_uid=133)
        with mock.patch.object(containers, "PROC_ROOT", root), mock.patch.object(integrity, "local_accounts", lambda: [account]), \
                mock.patch.object(boxnet, "_owner", lambda pid: (WEB, "web")), mock.patch.object(dnsowner, "_count", lambda: None), \
                mock.patch.object(dnsowner, "_cgroup_ids", lambda box: [321]):
            dnsowner.look()
        s = dnsowner._state
        self.assertEqual(s["forwarders"], {120, 133})
        self.assertEqual(s["also"], {0, 1500})
        self.assertEqual((s["ids"], list(s["boxes"].values()), s["embedded"]), ({321: WEB}, [WEB], True))
        self.assertEqual(s["shared"], frozenset())
        os.unlink(f"{root}/50/ns/net")
        os.symlink("net:[1]", f"{root}/50/ns/net")               # con la red del host
        with mock.patch.object(containers, "PROC_ROOT", root), mock.patch.object(integrity, "local_accounts", lambda: [account]), \
                mock.patch.object(boxnet, "_owner", lambda pid: (WEB, "web")), mock.patch.object(dnsowner, "_count", lambda: None), \
                mock.patch.object(dnsowner, "_cgroup_ids", lambda box: [321]), mock.patch.object(dnsowner, "DOCKER_SOCK", "/nonexistent"):
            dnsowner.look()
        self.assertEqual(s["shared"], {0, os.stat(root).st_uid})
        self.assertLessEqual(s["shared"], s["also"])
        self.assertEqual(list(s["boxes"].values()), [WEB])


class OverTheLimit(unittest.TestCase):
    """Lo que pasa de su límite no se mira, pero se cuenta y llega al estado."""
    def setUp(self):
        dnsowner.reset()
        self.addCleanup(dnsowner.reset)

    def count(self, **got):
        with mock.patch("arx.modules.nftnl.counters", lambda: {n: (0, v) for n, v in got.items()}):
            dnsowner._count()
        return dnsowner.status()["over"]

    def test_containers_and_this_host_in_one_count(self):
        self.assertEqual(self.count(dns_over=1701), 1701)
        self.assertEqual(self.count(dns_over=1701, dnsbox_seen=50, dnsbox_kept=30), 1721)
        self.assertEqual(self.count(dns_over=1801, dnsbox_seen=60, dnsbox_kept=30), 1831)

    def test_a_table_made_again_adds_to_what_was_counted(self):
        self.count(dns_over=100, dnsbox_seen=50, dnsbox_kept=30)
        self.assertEqual(self.count(dns_over=7, dnsbox_seen=4, dnsbox_kept=4), 127)
        self.assertEqual(self.count(dns_over=9, dnsbox_seen=5, dnsbox_kept=4), 130)

    def test_a_table_that_is_not_there_forgets_nothing(self):
        self.count(dns_over=100)
        self.assertEqual(self.count(), 100)
        self.assertEqual(self.count(dns_over=5), 105)
        with mock.patch("arx.modules.nftnl.counters", lambda: None):
            dnsowner._count()
        self.assertEqual(dnsowner.status()["over"], 105)

    def test_a_table_about_to_be_made_again_is_read_first(self):
        self.count(dns_over=100)
        kernel = {"dns_over": (0, 160)}

        def load():
            kernel.update(dns_over=(0, 0))
            return True
        with mock.patch("arx.modules.nftnl.counters", lambda: dict(kernel)):
            self.assertFalse(dnsowner.remade(lambda: False))
            self.assertEqual(dnsowner.status()["over"], 160)
            self.assertTrue(dnsowner.remade(load))
            self.assertEqual(dnsowner.status()["over"], 160)
        self.assertEqual(self.count(dns_over=500), 660)          # aunque ya lleve más que antes

    def test_tablestate_says_when_it_makes_the_table(self):
        from arx.modules import tablestate
        view = tablestate._View(*[None] * len(tablestate._View._fields))._replace(
            pieces={}, ways={}, table=mock.Mock(sets={}))
        self.count(dns_over=100)
        with mock.patch("arx.modules.nftnl.counters", lambda: {"dns_over": (0, 130)}), \
                mock.patch("arx.modules.profile.enforced_now", lambda: {}), \
                mock.patch.object(tablestate, "_script", lambda *_a: lambda _saved: "x\n"), \
                mock.patch.object(tablestate, "_blocks_lock", contextlib.nullcontext), \
                mock.patch.object(tablestate.nftrules, "_load", lambda text: True):
            self.assertTrue(tablestate._whole(view))
        self.assertEqual(self.count(dns_over=200), 330)

    def test_counters_that_are_put_again_start_from_zero(self):
        self.count(dns_over=100, dnsbox_seen=50, dnsbox_kept=30)
        dnsowner.new_counters("counter dns_over {\n")
        self.assertEqual(self.count(dns_over=110, dnsbox_seen=60, dnsbox_kept=55), 135)

    def test_it_reaches_the_gate_without_containers(self):
        asked = []

        def ask(req):
            asked.append(req)
            return {"ok": True, "events": [], "last": 0, "clients": True, "can_box": True, "boxes": 0}
        dnsowner.settle(NOW, ask)
        asked.clear()
        dnsowner._state.update(sent=None, told=[], pulled=float("-inf"))
        dnsowner.settle(NOW, ask)
        self.assertEqual(asked, [])                              # nada que decir: no se pregunta
        self.count(dns_over=12)
        dnsowner.settle(NOW, ask)
        dnsowner._state["pulled"] = float("-inf")
        dnsowner.settle(NOW, ask)
        self.assertEqual([(r["boxes"], r["over"]) for r in asked], [([], 12)])   # una vez por mirada


class Status(unittest.TestCase):
    def test_told(self):
        text = dnsasked.told({"clients": True, "can_box": True, "boxes": 2, "why": {}}, None, 30)
        self.assertIn("2 contenedor(es)", text)
        self.assertIn("30 consultas", text)
        self.assertIn("no se sabe quién", dnsasked.told({"clients": False, "can_box": True, "why": {"clients": "x"}}, None))
        self.assertIn("apagado", dnsasked.told(None, "apagado"))
        self.assertNotIn("límite", dnsasked.told(None, "apagado"))
        text = dnsasked.told(None, "apagado", 30)
        self.assertTrue("apagado" in text and "30 consultas" in text, text)

    def test_the_gate_keeps_the_count_without_its_programs(self):
        from arx.modules import selfprotect
        cls = next(v for v in vars(selfprotect).values() if isinstance(v, type) and "_dns_asked" in vars(v))
        gate = mock.Mock(da=None, da_why="apagado", da_over=0)
        self.assertEqual(cls._dns_asked(gate, {"boxes": [], "over": 7}), {"ok": False, "why": "apagado"})
        self.assertEqual(gate.da_over, 7)


if __name__ == "__main__":
    unittest.main()

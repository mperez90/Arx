"""De quién es cada consulta DNS: contenedores, resolutores locales y lo que no se puede saber."""
import os
import socket
import struct
import sys
import tempfile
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
        self.assertIn("delete rule inet arx forward handle 10", dnsowner.rules_text(done.replace("dnsbox-v1", "dnsbox-v0"), 9))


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
            dnsowner.note(0, query("own.shop.example", 3), NOW + 5)
            dnsowner.arrived(6.0, NOW + 6)
            self.settle(NOW + 7)
            dnsowner.arrived(9.0, NOW + 9)                       # sin el aviso, lo demás sigue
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


class Status(unittest.TestCase):
    def test_told(self):
        text = dnsasked.told({"clients": True, "can_box": True, "boxes": 2, "why": {}, "over": 30}, None)
        self.assertIn("2 contenedor(es)", text)
        self.assertIn("30 consultas", text)
        self.assertIn("no se sabe quién", dnsasked.told({"clients": False, "can_box": True, "why": {"clients": "x"}}, None))
        self.assertIn("apagado", dnsasked.told(None, "apagado"))


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · cobertura-red, 06-H6: túneles DNS de cualquier cuenta (subdominios únicos, nombres codificados, TXT/NULL,
NXDOMAIN), sus exenciones (listas negras de correo, ACME, búsquedas inversas) y DNS sobre HTTPS desde un programa que no
es de ningún paquete."""
import os
import pwd
import random
import socket
import string
import struct
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, dnstunnel, intrusion, netcover  # noqa: E402

NOW = 1_765_400_000.0


def qname(name: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def query(name: str, qtype=1, qid=1) -> bytes:
    dns = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", qtype, 1)
    udp = struct.pack("!HHHH", 50000, 53, 8 + len(dns), 0) + dns
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton("10.0.0.4"),
                       socket.inet_aton("127.0.0.53")) + udp


def response(name: str, qid=1, rcode=0, ips=()) -> bytes:
    dns = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, len(ips), 0, 0) + qname(name) + struct.pack("!HH", 1, 1)
    for ip in ips:
        dns += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    udp = struct.pack("!HHHH", 53, 50000, 8 + len(dns), 0) + dns
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton("127.0.0.53"),
                       socket.inet_aton("10.0.0.4")) + udp


class Tunnel(unittest.TestCase):
    def setUp(self):
        dnstunnel._pairs.clear()
        dnstunnel._pending.clear()
        dnstunnel._resolved.clear()
        dnstunnel._state.update(told={}, listening=True)
        self.addCleanup(dnstunnel._state.update, {"listening": False})
        table = {1001: "test", 101: "systemd-resolve", 110: "postfix"}
        self.p = mock.patch("pwd.getpwuid", side_effect=lambda u: pwd.struct_passwd(
            (table[int(u)], "x", int(u), int(u), "", "/", "/bin/bash")))
        self.p.start()
        self.addCleanup(self.p.stop)

    def test_parsing_queries_and_answers(self):
        self.assertEqual(dnstunnel.query_of(query("a.example.com", 16, 7)), (7, "a.example.com", 16))
        r = dnstunnel.response_of(response("a.example.com", 7, ips=("45.9.148.99",)))
        self.assertEqual(r, (7, "a.example.com", 0, ["45.9.148.99"]))
        self.assertIsNone(dnstunnel.query_of(response("a.example.com")))

    def test_an_iodine_like_tunnel_is_high(self):
        rng = random.Random(1)
        for i in range(80):
            label = "".join(rng.choice(string.ascii_lowercase + "012345") for _ in range(56))
            dnstunnel.note_query(1001, query(f"{label}.t.evil-tunnel.com", qtype=10, qid=i), NOW + i)
        (f,) = dnstunnel.judge(False, now=NOW + 100)[0]
        self.assertEqual((f["kind"], f["sev"], f["target"]["domain"], f["item"]), ("dns_tunnel", "high",
                                                                                 "evil-tunnel.com",
                                                                                 "test|evil-tunnel.com"))
        self.assertEqual(attack.technique_ids("dns_tunnel"), ["T1071.004", "T1572", "T1048"])
        self.assertEqual(intrusion.signal_of(f), ("c2", 3))
        self.assertEqual(intrusion.actor_of(f)[0], "test")

    def test_many_nxdomain_short_names_is_medium(self):
        for i in range(60):
            name = f"x{i:03d}.dga-like.net"
            dnstunnel.note_query(1001, query(name, qid=i), NOW)
            dnstunnel.note_response(response(name, qid=i, rcode=3), NOW)
        (f,) = dnstunnel.judge(False, now=NOW + 10)[0]
        self.assertEqual(f["sev"], "med")
        self.assertEqual(f["target"]["nx_share"], 1.0)

    def test_a_cdn_with_many_short_names_that_resolve_is_nothing(self):
        for i in range(120):
            name = f"img{i}.cdn.example.org"
            dnstunnel.note_query(1001, query(name, qid=i), NOW)
            dnstunnel.note_response(response(name, qid=i, ips=("203.0.113.5",)), NOW)
        self.assertEqual(dnstunnel.judge(False, now=NOW + 10)[0], [])

    def test_mail_blocklists_reverse_lookups_acme_resolvers_and_learning(self):
        for i in range(200):
            dnstunnel.note_query(1001, query(f"{i % 250}.{i // 250}.113.203.zen.spamhaus.org", qid=i), NOW)
            dnstunnel.note_query(1001, query(f"{i}.2.0.192.bl.unknown-rbl.example", qid=i), NOW)
            dnstunnel.note_query(1001, query(f"{i}.0.168.192.in-addr.arpa", 12, qid=i), NOW)
            dnstunnel.note_query(110, query(f"{'ab' * 30}{i}.other.example", 16, qid=i), NOW)   # postfix
            dnstunnel.note_query(101, query(f"{'cd' * 30}{i}.relay.example", 16, qid=i), NOW)   # el resolutor
        self.assertEqual(dnstunnel.judge(False, now=NOW + 10)[0], [])
        rng = random.Random(2)
        for i in range(60):
            label = "".join(rng.choice(string.ascii_lowercase) for _ in range(50))
            dnstunnel.note_query(1001, query(f"{label}.dyn.company.com", 16, qid=1000 + i), NOW)
        found, learn = dnstunnel.judge(True, now=NOW + 20)
        self.assertEqual((found, learn), ([], ["test|company.com"]))
        self.assertEqual(dnstunnel.judge(False, known=set(learn), now=NOW + 30)[0], [])

    def test_resolved_addresses_feed_the_beacon_check(self):
        dnstunnel.note_query(1001, query("api.example.com", qid=9), NOW)
        dnstunnel.note_response(response("api.example.com", qid=9, ips=("198.51.100.7",)), NOW)
        self.assertTrue(dnstunnel.resolved("198.51.100.7", NOW + 60))
        self.assertFalse(dnstunnel.resolved("45.9.148.99", NOW + 60))
        dnstunnel._state["listening"] = False
        self.assertIsNone(dnstunnel.resolved("198.51.100.7", NOW + 60))

    def test_nflog_dispatch(self):
        def attr(t, v):
            raw = struct.pack("=HH", 4 + len(v), t) + v
            return raw + b"\0" * ((-len(raw)) % 4)
        body = struct.pack("=BBH", 2, 0, 0) + attr(10, dnstunnel.PREFIX_Q.encode() + b"\0") + \
            attr(9, query("a.b.example.com")) + attr(11, struct.pack("!I", 1001))
        data = struct.pack("=IHHII", 16 + len(body), 4 << 8, 0, 0, 0) + body
        before = dnstunnel._state["queries"]
        netcover.dispatch(netcover.packets(data), NOW)
        self.assertEqual(dnstunnel._state["queries"], before + 1)

    def test_rules(self):
        text = dnstunnel.rules_text("", 9)
        self.assertIn('udp dport 53 limit rate 100/second burst 200 packets log prefix "arxdnsq:" group 9', text)
        self.assertIn('udp sport 53 limit rate', text)
        self.assertEqual(dnstunnel.rules_text('"arxdnsq:" "arxdnsr:"', 9), "")


class DoH(unittest.TestCase):
    def setUp(self):
        dnstunnel._state.update(told={})

    def test_an_unpackaged_program_talking_to_a_public_resolver_on_443(self):
        owners = [{"remote_ip": "1.1.1.1", "remote_port": 443, "exe": "/tmp/.x/implant", "pid": 4242},
                  {"remote_ip": "1.1.1.1", "remote_port": 443, "exe": "/usr/bin/firefox", "pid": 7},
                  {"remote_ip": "203.0.113.9", "remote_port": 443, "exe": "/tmp/.x/other", "pid": 8}]
        pkg = {"/usr/bin/firefox": "firefox"}
        found = dnstunnel.doh(False, owners=owners, package_of=pkg.get, recent={("1.1.1.1", 443)}, now=NOW)
        self.assertEqual([(f["kind"], f["target"]["exe"]) for f in found], [("dns_over_https", "/tmp/.x/implant")])
        self.assertEqual(intrusion.signal_of({**found[0], "sev": "med"}), ("c2", 2))

    def test_walking_proc_for_owners_happens_at_most_every_five_minutes(self):
        """Un resolutor con DoT habla sin parar: buscar los dueños en /proc cada barrido costaría (como mucho cada 5 min)."""
        from arx.modules import recon
        calls = []
        real = recon.connection_owners
        recon.connection_owners = lambda all_netns=False: calls.append(1) or []
        self.addCleanup(setattr, recon, "connection_owners", real)
        dnstunnel._state.pop("doh_at", None)
        for t in (0, 30, 60, dnstunnel.DOH_EVERY_S + 1):
            dnstunnel.doh(False, package_of=lambda e: None, recent={("1.1.1.1", 853)}, now=NOW + t)
        self.assertEqual(len(calls), 2)

    def test_nothing_is_walked_without_a_recent_contact(self):
        def boom():
            raise AssertionError("no debía buscar dueños")
        self.assertEqual(dnstunnel.doh(False, owners=None, package_of=boom, recent={("8.8.4.4", 53)}, now=NOW), [])


if __name__ == "__main__":
    unittest.main()

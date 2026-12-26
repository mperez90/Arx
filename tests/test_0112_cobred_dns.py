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
        for kept in (dnstunnel._pairs, dnstunnel._pending, dnstunnel._asked, dnstunnel._resolved):
            kept.clear()
            self.addCleanup(kept.clear)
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
        for i in range(60):   # solo volumen con NXDOMAIN (medio): se aprende mientras la base madura
            name = f"h{i:03d}.dyn.company.com"
            dnstunnel.note_query(1001, query(name, qid=1000 + i), NOW)
            dnstunnel.note_response(response(name, qid=1000 + i, rcode=3), NOW)
        found, learn = dnstunnel.judge(True, now=NOW + 20)
        self.assertEqual((found, learn), ([], ["test|company.com"]))
        self.assertEqual(dnstunnel.judge(False, known=set(learn), now=NOW + 30)[0], [])

    def test_an_encoded_or_txt_tunnel_is_never_learned_in_silence(self):
        """Ronda 3 (S-N3): ni mientras la base madura ni en la ventana de 7 días tras actualizar."""
        rng = random.Random(2)
        for i in range(60):
            label = "".join(rng.choice(string.ascii_lowercase) for _ in range(50))
            dnstunnel.note_query(1001, query(f"{label}.dyn.company.com", 16, qid=1000 + i), NOW)
        found, learn = dnstunnel.judge(True, now=NOW + 20)
        self.assertEqual(([f["sev"] for f in found], learn), (["high"], []))

    def tunnel(self, fmt, uid=1001, qtype=16, n=80, seed=3):
        rng = random.Random(seed)
        for i in range(n):
            data = "".join(rng.choice(string.ascii_lowercase + "234567") for _ in range(52))
            dnstunnel.note_query(uid, query(fmt.format(data=data), qtype=qtype, qid=i), NOW + i)
        return dnstunnel.judge(False, now=NOW + 100)[0]

    def test_an_exempt_label_in_front_no_longer_hides_a_tunnel(self):
        """S8: con `_acme-challenge.`, una IP al revés o `x._domainkey.` delante, el túnel seguía sin verse."""
        for fmt in ("_acme-challenge.{data}.t.evil-tunnel.com", "1.2.3.4.{data}.evil-tunnel.com",
                    "x._domainkey.{data}.evil-tunnel.com", "{data}.x._domainkey.evil-tunnel.com",
                    "{data}._dmarc.evil-tunnel.com", "{data}.4.3.2.1.in-addr.arpa", "{data}.f.f.ip6.arpa"):
            dnstunnel._pairs.clear()
            dnstunnel._state["told"].clear()
            found = self.tunnel(fmt)
            self.assertEqual([f["sev"] for f in found], ["high"], fmt)

    def test_the_real_forms_stay_exempt(self):
        for i in range(90):
            dnstunnel.note_query(1001, query(f"_acme-challenge.shop{i}.example.com", 16, qid=i), NOW)
            dnstunnel.note_query(1001, query(f"s{i}._domainkey.example.org", 16, qid=i), NOW)
            dnstunnel.note_query(1001, query(f"_dmarc.mail{i}.example.net", 16, qid=i), NOW)
            dnstunnel.note_query(1001, query(f"{i}.2.0.192.in-addr.arpa", 12, qid=i), NOW)
            dnstunnel.note_query(1001, query(".".join(f"{(i * 7 + k) % 16:x}" for k in range(32)) + ".ip6.arpa", 12,
                                             qid=i), NOW)
            dnstunnel.note_query(0, query(f"api{i}.example.com.default.svc.cluster.local", 1, qid=i), NOW)
            dnstunnel.note_query(0, query(f"web-{i}.service.consul", 16, qid=i), NOW)
            dnstunnel.note_query(0, query(f"x{i}.default.svc", 16, qid=i), NOW)
        self.assertEqual(dnstunnel.judge(False, now=NOW + 10)[0], [])

    def test_more_acme_names_than_a_certificate_has_count_again(self):
        for i in range(dnstunnel.EXEMPT_UNIQUE_MAX + 60):
            dnstunnel.note_query(1001, query(f"_acme-challenge.h{i}.example.com", 16, qid=i), NOW)
        (f,) = dnstunnel.judge(False, now=NOW + 10)[0]
        self.assertEqual((f["sev"], f["target"]["unique"]), ("high", 60))

    def test_an_ip_prefix_only_exempts_under_a_known_blocklist(self):
        self.assertTrue(dnstunnel.exempt("4.3.2.1.zen.spamhaus.org"))
        self.assertTrue(dnstunnel.exempt("abcdefghijkl.4.3.2.1.dnsbl.httpbl.org"))
        self.assertFalse(dnstunnel.exempt("4.3.2.1.bl.unknown-rbl.example"))
        self.assertFalse(dnstunnel.exempt("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"))

    def test_dns_over_tcp_is_read(self):
        dns = struct.pack("!HHHHHH", 5, 0x0100, 1, 0, 0, 0) + qname("a.b.example.com") + struct.pack("!HH", 16, 1)
        tcp = struct.pack("!HHIIBBHHH", 50001, 53, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + struct.pack("!H", len(dns)) + dns
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, socket.inet_aton("10.0.0.4"),
                         socket.inet_aton("9.9.9.9")) + tcp
        self.assertEqual(dnstunnel.query_of(ip), (5, "a.b.example.com", 16))

    def test_mail_accounts_of_cpanel_zimbra_and_mail_are_quiet(self):
        self.assertTrue({"mailnull", "zimbra", "mail"} <= dnstunnel.MAIL_USERS)
        users = [pwd.struct_passwd((n, "x", u, u, "", "/", "/bin/false")) for n, u in
                 (("root", 0), ("mailnull", 47), ("systemd-resolve", 101), ("ana", 1000), ("zimbra", 990))]
        from arx.modules import integrity
        with mock.patch.object(integrity, "local_accounts", lambda path=None: users):
            self.assertEqual(dnstunnel.quiet_uids(), [47, 101, 990])

    def test_mail_and_resolvers_are_judged_by_the_shape_of_the_domain(self):
        """Ronda 3 (S-N5): `mail()` a x@<datos>.evil.com hacía que postfix (excluido en el núcleo) resolviera el MX y los
        datos salían sin registro. Ahora se registran con su propio límite y cuentan los nombres codificados; sus TXT y
        NXDOMAIN, no."""
        # verificación final (N5): con un límite por cada uid (un flood de nombres inexistentes no satura a los demás)
        self.assertIn('meta skuid @dns_quiet update @dns_rlq { meta skuid limit rate 50/second burst 100 packets } '
                      'log prefix "arxdnsm:"', dnstunnel.rules_text("", 9))
        rng = random.Random(8)
        for i in range(70):
            data = "".join(rng.choice(string.ascii_lowercase + "234567") for _ in range(56))
            dnstunnel.note_query(110, query(f"{data}.evil-mx.com", 15, qid=i), NOW + i, quiet=True)
            dnstunnel.note_query(110, query(f"spf{i}.senders.example", 16, qid=500 + i), NOW + i, quiet=True)
            name = f"nx{i}.spammy.example"
            dnstunnel.note_query(110, query(name, 15, qid=900 + i), NOW + i, quiet=True)
            dnstunnel.note_response(response(name, qid=900 + i, rcode=3), NOW + i)
        found = dnstunnel.judge(False, now=NOW + 100)[0]
        self.assertEqual([(f["item"], f["sev"]) for f in found], [("postfix|evil-mx.com", "high")])

    def test_what_the_resolver_repeats_is_said_once_by_the_client(self):
        rng = random.Random(9)
        for i in range(70):
            data = "".join(rng.choice(string.ascii_lowercase + "234567") for _ in range(56))
            dnstunnel.note_query(1001, query(f"{data}.t.evil-tunnel.com", 16, qid=i), NOW + i)
            dnstunnel.note_query(101, query(f"{data}.t.evil-tunnel.com", 16, qid=i), NOW + i, quiet=True)
        found = dnstunnel.judge(False, now=NOW + 100)[0]
        self.assertEqual([f["item"] for f in found], ["test|evil-tunnel.com"])

    def test_many_short_random_names_are_a_tunnel_too(self):
        """Verificación final (nuevo 2, poc4.py): 2000 nombres únicos de ~46 caracteres por A en 5 min no se veían."""
        import base64
        rng = random.Random(4)
        for i in range(2000):
            data = base64.b32encode(bytes(rng.randrange(256) for _ in range(20))).decode().strip("=").lower()
            dnstunnel.note_query(1001, query(f"{data}.t.evil-c2.com", 1, qid=i % 65535), NOW + i * 0.1)
        (f,) = dnstunnel.judge(False, now=NOW + 250)[0]
        self.assertEqual((f["sev"], f["item"]), ("high", "test|evil-c2.com"))
        self.assertLess(f["target"]["mean_len"], dnstunnel.LONG_NAME)

    def test_false_positives_measured_with_cdns_crawlers_and_telemetry(self):
        """Lo que genera nombres «aleatorios» sin ser un túnel: distribuciones de CloudFront, nombres de Akamai, un rastreador
        que visita muchos blogs. Nada. Una telemetría con un UUID nuevo por evento sí avisa (ya lo hacía la regla de nombres
        largos de la fase 1: 36 caracteres aleatorios + el dominio pasan de 50); se acepta con arx accept."""
        rng = random.Random(5)
        alnum = string.ascii_lowercase + string.digits
        for i in range(150):   # 150 distribuciones distintas de CloudFront en 5 min: ya es mucho
            dnstunnel.note_query(1001, query("d" + "".join(rng.choice(alnum) for _ in range(13)) + ".cloudfront.net",
                                             qid=i), NOW)
        for i in range(400):   # Akamai: etiquetas cortas
            dnstunnel.note_query(1001, query(f"e{rng.randrange(99999)}.dscx.akamaiedge.net", qid=i), NOW)
        words = ["cooking", "travel", "garden", "photo", "music", "family", "design", "recipes", "notes", "journal"]
        for i in range(300):   # un rastreador: nombres con palabras
            name = rng.choice(words) + rng.choice(words) + rng.choice(words) + str(rng.randrange(100))
            dnstunnel.note_query(1001, query(f"{name}.blogspot.com", qid=i), NOW)
        self.assertEqual(dnstunnel.judge(False, now=NOW + 10)[0], [])
        import uuid
        for i in range(250):
            dnstunnel.note_query(1001, query(f"{uuid.UUID(int=rng.getrandbits(128))}.events.example-apm.io", qid=i),
                                 NOW + 20)
        found = dnstunnel.judge(False, now=NOW + 30)[0]
        self.assertEqual([f["target"]["domain"] for f in found], ["example-apm.io"])

    def test_resolved_addresses_feed_the_beacon_check(self):
        dnstunnel.note_query(1001, query("api.example.com", qid=9), NOW)
        dnstunnel.note_response(response("api.example.com", qid=9, ips=("198.51.100.7",)), NOW)
        self.assertTrue(dnstunnel.resolved("198.51.100.7", NOW + 60))
        self.assertFalse(dnstunnel.resolved("45.9.148.99", NOW + 60))
        dnstunnel._state["listening"] = False
        self.assertIsNone(dnstunnel.resolved("198.51.100.7", NOW + 60))

    def test_an_answer_nobody_here_asked_for_is_not_adopted(self):
        """Una respuesta forjada desde la red (origen 53 hacia un puerto UDP abierto) no convierte una IP en «resuelta»;
        la respuesta a una consulta de este host, sí (el mismo servidor, el mismo puerto, el mismo id y nombre)."""
        dnstunnel.note_response(response("wordpress.org", qid=0x1234, ips=("45.9.148.99",)), NOW)
        self.assertFalse(dnstunnel.resolved("45.9.148.99", NOW + 1))
        dnstunnel.note_query(1001, query("wordpress.org", qid=77), NOW)
        dnstunnel.note_response(response("wordpress.org", qid=78, ips=("45.9.148.98",)), NOW)   # otro id
        self.assertFalse(dnstunnel.resolved("45.9.148.98", NOW + 1))
        dnstunnel.note_response(response("wordpress.org", qid=77, ips=("45.9.148.97",)), NOW + 1)
        self.assertTrue(dnstunnel.resolved("45.9.148.97", NOW + 2))
        dnstunnel.note_response(response("wordpress.org", qid=77, ips=("45.9.148.96",)), NOW + 2)   # ya contestada
        self.assertFalse(dnstunnel.resolved("45.9.148.96", NOW + 3))
        self.assertEqual(dnstunnel.domain_of("45.9.148.99", NOW + 3), None)

    def test_the_answer_comes_from_the_server_and_to_the_port_that_asked(self):
        dnstunnel.note_query(1001, query("api.example.com", qid=5), NOW)
        other = bytearray(response("api.example.com", qid=5, ips=("198.51.100.9",)))
        other[12:16] = socket.inet_aton("9.9.9.9")                       # otro servidor
        dnstunnel.note_response(bytes(other), NOW)
        self.assertFalse(dnstunnel.resolved("198.51.100.9", NOW + 1))
        moved = bytearray(response("api.example.com", qid=5, ips=("198.51.100.8",)))
        moved[22:24] = struct.pack("!H", 50001)                            # otro puerto de este host
        dnstunnel.note_response(bytes(moved), NOW)
        self.assertFalse(dnstunnel.resolved("198.51.100.8", NOW + 1))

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
        text = dnstunnel.rules_text("", 9, quiet=[101, 110])
        q = ('meta skuid != @dns_quiet update @dns_rl { meta skuid limit rate 100/second burst 200 packets } '
             'log prefix "arxdnsq:" group 9 return')
        self.assertIn(f"add rule inet arx dnsq {q}\n", text)
        self.assertIn("output udp dport 53 jump dnsq\n", text)
        self.assertIn("output tcp dport 53 tcp flags & psh == psh jump dnsq\n", text)
        # las respuestas, solo de una conversación que empezó este host
        self.assertIn("input ct state established ct direction reply udp sport 53 jump dnsqr\n", text)
        self.assertIn("dnsqr update @dns_rlr { socket cgroupv2 level 2 limit rate", text)
        self.assertIn("dnsqr socket wildcard <= 1 counter name dns_over\n", text)
        self.assertIn("input ct state established ct direction reply tcp sport 53 tcp flags & psh == psh "
                      "jump dnsqr\n", text)
        self.assertIn("add element inet arx dns_quiet { 101, 110 }", text)
        self.assertIn("dnsqr limit rate 100/second burst 200 packets log prefix \"arxdnsr:\" group 9 return\n"
                      "add rule inet arx dnsqr counter name dns_over\n",
                      dnstunnel.rules_text("", 9, cgroup_key=False))
        self.assertNotIn("cgroupv2", dnstunnel.rules_text("", 9, cgroup_key=False))
        present = ("counter dns_over {\nset dns_quiet {\nset dns_rl {\nset dns_rlr {\nset dns_rlq {\ntable inet arx {\n\tchain output {\n"
                   '\t\tudp dport 53 jump dnsq # handle 5\n\t\ttcp dport 53 jump dnsq # handle 6\n\t}\n\tchain dnsq {\n'
                   f'\t\t{q} # handle 9\n'
                   '\t\tmeta skuid @dns_quiet update @dns_rlq { x } log prefix "arxdnsm:" return # handle 10\n'
                   '\t\tcounter name "dns_over" # handle 11\n'
                   '\t}\n\tchain input {\n'
                   '\t\tct state established ct direction reply udp sport 53 jump dnsqr # handle 7\n'
                   '\t\tct state established ct direction reply tcp sport 53 jump dnsqr # handle 8\n\t}\n'
                   '\tchain dnsqr {\n\t\tupdate @dns_rlr { x } log prefix "arxdnsr:" return # handle 12\n'
                   '\t\tsocket wildcard <= 1 counter name "dns_over" # handle 13\n\t}\n}\n')
        self.assertEqual(dnstunnel.rules_text(present, 9), "")
        # las de antes (cualquier UDP con origen 53) se sustituyen por su handle
        before = present.replace("ct state established ct direction reply ", "")
        again = dnstunnel.rules_text(before, 9)
        self.assertIn("delete rule inet arx input handle 7", again)
        self.assertIn("delete rule inet arx input handle 8", again)

        # y las que no contaban lo que pasa de su límite, enteras
        again = dnstunnel.rules_text(present.replace('\t\tcounter name "dns_over" # handle 11\n', ""), 9)
        self.assertEqual([h for h in (5, 6, 7, 8, 9, 10, 12, 13) if f"handle {h}\n" not in again], [])
        self.assertTrue(again.index('"arxdnsm:" group 9 return\n') < again.index("add rule inet arx dnsq counter name dns_over\n"))
        self.assertNotIn("add counter", again)
        again = dnstunnel.rules_text(present.replace('\t\tsocket wildcard <= 1 counter name "dns_over" # handle 13\n', ""), 9)
        self.assertEqual([h for h in (5, 6, 7, 8, 9, 10, 11, 12) if f"handle {h}\n" not in again], [])

    def test_the_rules_of_before_are_replaced_by_their_handle(self):
        old = ("table inet arx {\n\tchain output {\n\t\tudp dport 53 limit rate 100/second burst 200 packets "
               'log prefix "arxdnsq:" group 9 # handle 21\n\t}\n\tchain input {\n\t\tudp sport 53 limit rate '
               '100/second burst 200 packets log prefix "arxdnsr:" group 9 # handle 22\n\t}\n}\n')
        text = dnstunnel.rules_text(old, 9)
        self.assertIn("delete rule inet arx output handle 21", text)
        self.assertIn("delete rule inet arx input handle 22", text)
        self.assertIn("add set inet arx dns_rl { type uid;", text)
        self.assertEqual(text.count('log prefix "arxdnsq:"'), 1)


class DoH(unittest.TestCase):
    def setUp(self):
        dnstunnel._state.update(told={}, told_doh={})

    def test_cloudflare_dns_com_and_the_other_resolvers_are_known(self):
        for ip in ("104.16.248.249", "1.1.1.2", "9.9.9.10", "45.90.28.17", "76.76.2.11", "194.242.2.4",
                   "2606:4700:4700::1113", "::ffff:8.8.8.8", "146.112.41.2"):
            self.assertTrue(dnstunnel.doh_resolver(ip), ip)
        for ip in ("104.16.0.1", "203.0.113.9", "x"):
            self.assertFalse(dnstunnel.doh_resolver(ip), ip)

    def test_curl_or_python3_from_a_package_are_not_exempt_but_a_packaged_browser_or_resolver_is(self):
        owners = [{"remote_ip": "104.16.248.249", "remote_port": 443, "exe": "/usr/bin/curl", "pid": 10},
                  {"remote_ip": "1.1.1.1", "remote_port": 443, "exe": "/usr/bin/python3.12", "pid": 11},
                  {"remote_ip": "1.1.1.1", "remote_port": 853, "exe": "/usr/lib/systemd/systemd-resolved", "pid": 12},
                  {"remote_ip": "1.1.1.1", "remote_port": 443, "exe": "/opt/cf/cloudflared", "pid": 13}]
        pkg = {"/usr/bin/curl": "curl", "/usr/bin/python3.12": "python3.12",
               "/usr/lib/systemd/systemd-resolved": "systemd-resolved"}
        scripts = {11: "/home/ana/exfil.py"}
        found, learn = dnstunnel.doh(False, owners=owners, package_of=pkg.get, recent={("1.1.1.1", 443)}, now=NOW,
                                     script_of=scripts.get)
        self.assertEqual(learn, [])
        self.assertEqual([f["item"] for f in found],
                         ["/usr/bin/curl", "/usr/bin/python3.12|/home/ana/exfil.py", "/opt/cf/cloudflared"])

    def test_it_learns_while_the_baseline_matures_and_tells_once_a_day(self):
        owners = [{"remote_ip": "8.8.8.8", "remote_port": 443, "exe": "/usr/local/bin/health", "pid": 20}]
        found, learn = dnstunnel.doh(True, owners=owners, package_of=lambda e: None, recent={("8.8.8.8", 443)},
                                     now=NOW)
        self.assertEqual((found, learn), ([], ["/usr/local/bin/health"]))
        self.assertEqual(dnstunnel.doh(False, known=learn, owners=owners, package_of=lambda e: None,
                                       recent={("8.8.8.8", 443)}, now=NOW)[0], [])
        told = [len(dnstunnel.doh(False, owners=owners, package_of=lambda e: None, recent={("8.8.8.8", 443)},
                                  now=NOW + t)[0]) for t in (0, 6 * 3600 + 1, 12 * 3600, 24 * 3600 + 2)]
        self.assertEqual(told, [1, 0, 0, 1])

    def test_an_unpackaged_program_talking_to_a_public_resolver_on_443(self):
        owners = [{"remote_ip": "1.1.1.1", "remote_port": 443, "exe": "/tmp/.x/implant", "pid": 4242},
                  {"remote_ip": "1.1.1.1", "remote_port": 443, "exe": "/usr/bin/firefox", "pid": 7},
                  {"remote_ip": "203.0.113.9", "remote_port": 443, "exe": "/tmp/.x/other", "pid": 8}]
        pkg = {"/usr/bin/firefox": "firefox"}
        found, _ = dnstunnel.doh(False, owners=owners, package_of=pkg.get, recent={("1.1.1.1", 443)}, now=NOW)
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
        self.assertEqual(dnstunnel.doh(False, owners=None, package_of=boom, recent={("8.8.4.4", 53)}, now=NOW),
                         ([], []))


if __name__ == "__main__":
    unittest.main()

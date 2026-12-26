"""Arx 0.1.3 · rawsock: qué busca el filtro de cada socket de paquete o crudo, y de quién son los programas eBPF que miran lo que llega.
Los filtros son los que compila tcpdump de la expresión que lleva cada uno al lado.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx import sdbus  # noqa: E402
from arx.modules import egressbook, flowwatch, fusefence, nethooks, netroles, provenance, rawsock, rootcheck  # noqa: E402
import test_013_rawsock as base  # noqa: E402
from test_013_rawsock import DAY, NOW, owned  # noqa: E402

RAW, DGRAM = socket.SOCK_RAW, socket.SOCK_DGRAM
VLAN = "0,0,0,0 2,0,0,0 2,0,0,1 30,0,0,fffff030 15,7,0,1 0,0,0,4 2,0,0,0 2,0,0,1 28,0,0,c "        # la etiqueta, quitada por la tarjeta o en su sitio
USUAL = {
    'what an administrator types':  # host 10.1.2.3 and tcp port 443
        "28,0,0,c 15,0,e,800 20,0,0,1a 15,2,0,a010203 20,0,0,1e 15,0,a,a010203 30,0,0,17 15,0,8,6 28,0,0,14 45,6,0,1fff b1,0,0,e 48,0,0,e "
        "15,2,0,1bb 48,0,0,10 15,0,1,1bb 6,0,0,ffff 6,0,0,0",
    'flags':  # tcp[tcpflags] & (tcp-syn|tcp-fin) != 0
        "28,0,0,c 15,0,8,800 30,0,0,17 15,0,6,6 28,0,0,14 45,4,0,1fff b1,0,0,e 50,0,0,1b 45,0,1,3 6,0,0,ffff 6,0,0,0",
    'http':  # tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420
        "28,0,0,c 15,0,d,800 30,0,0,17 15,0,b,6 28,0,0,14 45,9,0,1fff b1,0,0,e 50,0,0,1a 54,0,0,f0 74,0,0,2 c,0,0,0 7,0,0,0 40,0,0,e "
        "15,0,1,47455420 6,0,0,ffff 6,0,0,0",
    'dhcp':  # udp and (port 67 or port 68) and udp[244:4]=0x63825363 and udp[12:4]=0x5a6b7c8d
        "28,0,0,c 15,11,0,86dd 15,0,10,800 30,0,0,17 15,0,e,11 28,0,0,14 45,c,0,1fff b1,0,0,e 48,0,0,e 15,4,0,43 15,3,0,44 48,0,0,10 "
        "15,1,0,43 15,0,5,44 40,0,0,102 15,0,3,63825363 40,0,0,1a 15,0,1,5a6b7c8d 6,0,0,ffff 6,0,0,0",
    'lldp':  # (ether[0] & 1 = 1) and (ether proto 0x88cc or (ether[14:2]=0xaaaa and ether[16:1]=3 and ether[17:2]=0 and ether[19:2]=0xc and ether[21:1]=0x20))
        "30,0,0,0 54,0,0,1 15,0,d,1 28,0,0,c 15,a,0,88cc 28,0,0,e 15,0,9,aaaa 30,0,0,10 15,0,7,3 28,0,0,11 15,0,5,0 28,0,0,13 15,0,3,c "
        "30,0,0,15 15,0,1,20 6,0,0,ffff 6,0,0,0",
    'vrrp':  # vrrp
        "28,0,0,c 15,0,3,800 30,0,0,17 15,0,1,70 6,0,0,ffff 6,0,0,0",
    'ptp':  # ether proto 0x88f7 or udp port 319 or udp port 320
        "28,0,0,c 15,14,0,88f7 15,0,7,86dd 30,0,0,14 15,0,12,11 28,0,0,36 15,f,0,13f 15,e,0,140 28,0,0,38 15,c,b,13f 15,0,c,800 30,0,0,17 "
        "15,0,a,11 28,0,0,14 45,8,0,1fff b1,0,0,e 48,0,0,e 15,4,0,13f 15,3,0,140 48,0,0,10 15,1,0,13f 15,0,1,140 6,0,0,ffff 6,0,0,0",
    'a monitor':  # ip or ip6 or arp or vlan
        "28,0,0,c 15,5,0,800 15,4,0,86dd 15,3,0,806 15,2,0,8100 15,1,0,88a8 15,0,1,9100 6,0,0,ffff 6,0,0,0",
    'mdns':  # udp port 5353 and udp[10:2]&0x8000!=0
        "28,0,0,c 15,d,0,86dd 15,0,c,800 30,0,0,17 15,0,a,11 28,0,0,14 45,8,0,1fff b1,0,0,e 48,0,0,e 15,2,0,14e9 48,0,0,10 15,0,3,14e9 "
        "48,0,0,18 45,0,1,8000 6,0,0,ffff 6,0,0,0",
    'sizes':  # tcp port 80 and (((ip[2:2] - ((ip[0]&0xf)<<2)) - ((tcp[12]&0xf0)>>2)) != 0)
        "28,0,0,c 15,1b,0,86dd 15,0,1a,800 30,0,0,17 15,0,18,6 28,0,0,14 45,16,0,1fff b1,0,0,e 48,0,0,e 15,2,0,50 48,0,0,10 15,0,11,50 "
        "28,0,0,10 2,0,0,1 30,0,0,e 54,0,0,f 64,0,0,2 7,0,0,5 60,0,0,1 1c,0,0,0 2,0,0,5 b1,0,0,e 50,0,0,1a 54,0,0,f0 74,0,0,2 7,0,0,9 "
        "60,0,0,5 1d,1,0,0 6,0,0,ffff 6,0,0,0",
    'vlan':  # vlan and host 10.1.2.3 and tcp port 443
        VLAN + "15,2,0,8100 15,1,0,88a8 15,0,20,9100 61,0,0,1 48,0,0,c 15,0,1d,800 61,0,0,0 40,0,0,1a 15,3,0,a010203 61,0,0,0 40,0,0,1e "
        "15,0,17,a010203 61,0,0,0 50,0,0,17 15,0,14,6 61,0,0,0 48,0,0,14 45,11,0,1fff 61,0,0,0 50,0,0,e 54,0,0,f 64,0,0,2 c,0,0,0 7,0,0,0 "
        "48,0,0,e 15,8,0,1bb 61,0,0,0 50,0,0,e 54,0,0,f 64,0,0,2 c,0,0,0 7,0,0,0 48,0,0,10 15,0,1,1bb 6,0,0,ffff 6,0,0,0",
    'vlan in vlan, ipv6':  # vlan and vlan 7 and ip6 host 2001:db8::1
        VLAN + "15,2,0,8100 15,1,0,88a8 15,0,25,9100 61,0,0,1 48,0,0,c 15,2,0,8100 15,1,0,88a8 15,0,20,9100 61,0,0,0 48,0,0,e 54,0,0,fff "
        "15,0,1c,7 61,0,0,1 48,0,0,10 15,0,19,86dd 61,0,0,0 40,0,0,1a 15,0,9,20010db8 61,0,0,0 40,0,0,1e 15,0,6,0 61,0,0,0 40,0,0,22 15,0,3,0 "
        "61,0,0,0 40,0,0,26 15,c,0,1 61,0,0,0 40,0,0,2a 15,0,a,20010db8 61,0,0,0 40,0,0,2e 15,0,7,0 61,0,0,0 40,0,0,32 15,0,4,0 61,0,0,0 "
        "40,0,0,36 15,0,1,1 6,0,0,ffff 6,0,0,0",
    'ipv6':  # ip6 host 2001:db8::1:2:3
        "28,0,0,c 15,0,11,86dd 20,0,0,16 15,0,6,20010db8 20,0,0,1a 15,0,4,0 20,0,0,1e 15,0,2,1 20,0,0,22 15,8,0,20003 20,0,0,26 "
        "15,0,7,20010db8 20,0,0,2a 15,0,5,0 20,0,0,2e 15,0,3,1 20,0,0,32 15,0,1,20003 6,0,0,ffff 6,0,0,0",
    'arp':  # arp host 10.1.2.3
        "28,0,0,c 15,0,5,806 20,0,0,1c 15,2,0,a010203 20,0,0,26 15,0,1,a010203 6,0,0,ffff 6,0,0,0",
    'pppoe':  # pppoes and host 10.1.2.3
        "28,0,0,c 15,0,d,8864 28,0,0,14 15,0,4,21 20,0,0,22 15,8,0,a010203 20,0,0,26 15,6,7,a010203 15,1,0,806 15,0,5,8035 20,0,0,24 "
        "15,2,0,a010203 20,0,0,2e 15,0,1,a010203 6,0,0,ffff 6,0,0,0",
    'mpls':  # lo que compara «mpls and tcp port 443» con el puerto del paquete de dentro
        "28,0,0,c 15,0,3,8847 b1,0,0,12 48,0,0,12 15,0,1,1bb 6,0,0,ffff 6,0,0,0",
    'geneve':  # geneve and host 10.1.2.3
        "28,0,0,c 15,0,e,800 30,0,0,17 15,0,c,11 28,0,0,14 45,a,0,1fff b1,0,0,e 48,0,0,10 15,0,7,17c1 b1,0,0,e 50,0,0,16 54,0,0,c0 15,0,3,0 "
        "b1,0,0,e 87,0,0,0 1d,c,0,0 28,0,0,c 15,0,44,86dd 30,0,0,14 15,0,42,11 28,0,0,38 15,0,40,17c1 30,0,0,3e 54,0,0,c0 15,0,3d,0 0,0,0,28 "
        "7,0,0,0 1d,0,3a,0 4,0,0,16 7,0,0,0 4,0,0,2 2,0,0,0 50,0,0,0 54,0,0,3f 24,0,0,4 4,0,0,8 c,0,0,0 2,0,0,1 48,0,0,2 61,0,0,1 15,0,5,6558 "
        "87,0,0,0 4,0,0,c 2,0,0,0 4,0,0,2 7,0,0,0 3,0,0,2 0,0,0,0 15,0,25,0 61,0,0,0 48,0,0,0 15,0,3,800 61,0,0,2 40,0,0,c 15,1e,0,a010203 "
        "61,0,0,0 48,0,0,0 15,0,3,800 61,0,0,2 40,0,0,10 15,18,0,a010203 61,0,0,0 48,0,0,0 15,0,3,806 61,0,0,2 40,0,0,e 15,12,0,a010203 "
        "61,0,0,0 48,0,0,0 15,0,3,806 61,0,0,2 40,0,0,18 15,c,0,a010203 61,0,0,0 48,0,0,0 15,0,3,8035 61,0,0,2 40,0,0,e 15,6,0,a010203 "
        "61,0,0,0 48,0,0,0 15,0,4,8035 61,0,0,2 40,0,0,18 15,0,1,a010203 6,0,0,ffff 6,0,0,0",
}
FIXED = {
    'udp':  # udp[8:4]=0x11223344
        "28,0,0,c 15,0,8,800 30,0,0,17 15,0,6,11 28,0,0,14 45,4,0,1fff b1,0,0,e 40,0,0,16 15,0,1,11223344 6,0,0,ffff 6,0,0,0",
    'tcp':  # tcp[((tcp[12:1] & 0xf0) >> 2):4]=0x11223344
        "28,0,0,c 15,0,d,800 30,0,0,17 15,0,b,6 28,0,0,14 45,9,0,1fff b1,0,0,e 50,0,0,1a 54,0,0,f0 74,0,0,2 c,0,0,0 7,0,0,0 40,0,0,e "
        "15,0,1,11223344 6,0,0,ffff 6,0,0,0",
    'icmp6':  # ip6[48:4]=0x11223344
        "28,0,0,c 15,0,3,86dd 20,0,0,3e 15,0,1,11223344 6,0,0,ffff 6,0,0,0",
    'vlan':  # vlan and tcp[20:4]=0x11223344
        VLAN + "15,2,0,8100 15,1,0,88a8 15,0,12,9100 61,0,0,1 48,0,0,c 15,0,f,800 61,0,0,0 50,0,0,17 15,0,c,6 61,0,0,0 48,0,0,14 45,9,0,1fff "
        "61,0,0,0 50,0,0,e 54,0,0,f 64,0,0,2 c,0,0,0 7,0,0,0 40,0,0,22 15,0,1,11223344 6,0,0,ffff 6,0,0,0",
    'with no look at what kind of packet it is':  # ether[54:4]=0x11223344
        "20,0,0,36 15,0,1,11223344 6,0,0,ffff 6,0,0,0",
    'a protocol of its own':  # ether proto 0x88cc and ether[20:4]=0x11223344
        "28,0,0,c 15,0,3,88cc 20,0,0,14 15,0,1,11223344 6,0,0,ffff 6,0,0,0",
}


def insns(text: str) -> list[tuple]:
    return [tuple(int(x, 16) for x in p.split(",")) for p in text.split()]


def sock(inode: int, flt, proto: int = 0, kind: int = RAW, index: int = 0) -> bytes:
    """Un mensaje de sock_diag de un socket de paquete; `flt`: sus instrucciones, None sin permiso, [] sin filtro."""
    body = struct.pack("=BBHIII", 17, kind, proto, inode, 0, 0) + struct.pack("=HHIIIII", 24, 0, index, 0, 0, 0, 0)
    if flt is None:
        return body + struct.pack("=HH", 4, 7)
    code = b"".join(struct.pack("=HBBI", *i) for i in flt)
    return body + (struct.pack("=HH", 4 + len(code), 7) + code if code else b"")


class Values(unittest.TestCase):
    def test_what_is_usual_asks_for_nothing_odd(self):
        for name, text in USUAL.items():
            self.assertEqual(rawsock.looks_for(insns(text)), [], name)

    def test_a_fixed_value_in_what_the_packet_carries(self):
        for name, text in FIXED.items():
            self.assertEqual(rawsock.looks_for(insns(text)), [0x11223344], name)

    def test_the_number_a_program_marks_its_own_pings_with(self):
        flt = [(0x28, 0, 0, 24), (0x15, 0, 1, 4242), (6, 0, 0, 65535), (6, 0, 0, 0)]       # ip[4:2] de lo que lleva dentro el ICMP
        self.assertEqual(rawsock.looks_for(flt, 0, 0x0800, 1), [4242])
        self.assertEqual(rawsock.looks_for(flt, 0, 0x0800, 1, own=4242), [])
        flt[0] = (0x28, 0, 0, 24)                                                             # el identificador de un ping
        self.assertEqual(rawsock.looks_for(flt, 0, 0x0800, 1, own=rawsock.ANY), [])
        for at in ((0x20, 0, 0, 24), (0x28, 0, 0, 26)):                                     # con más que él, o con lo que va detrás, no
            self.assertEqual(rawsock.looks_for([at, *flt[1:]], 0, 0x0800, 1, own=rawsock.ANY), [4242])

    def test_it_ends_whatever_the_filter_is(self):
        self.assertEqual(rawsock.looks_for([]), [])
        self.assertEqual(rawsock.looks_for([(5, 0, 0, 0xFFFFFFFF)]), [])
        self.assertEqual(rawsock.looks_for([(0xFFFF, 255, 255, 0xFFFFFFFF)] * 3), [])
        self.assertEqual(rawsock.looks_for([(rawsock.MSH, 0, 0, 14), (0x87, 0, 0, 0), (0x15, 0, 0, 0x11223344)]), [])
        many = [i for n in range(600) for i in ((0x20, 0, 0, n), (0x15, 0, 1, n + 0x11223344), (0x02, 0, 0, n % 16), (0x28, 0, 0, 12), (0x15, 1, 0, n + 0x600))]
        self.assertTrue(rawsock.looks_for(many))
        big = [(0x20, 0, 0, 60), (0x15, 1, 0, 0x0800)] * 2048
        self.assertLessEqual(len(rawsock.looks_for(big)), 1)

    def test_the_values_of_an_ebpf_program(self):
        self.assertEqual(rawsock.odd_values({0, 6, 443, 0x0800, 0xDD86, 0xFFFFFFEA, 0x7F000001, 0x63825363, 0x63538263}), [])
        self.assertEqual(rawsock.odd_values({0x11223344, 53}), [0x11223344])


class Dump(unittest.TestCase):
    def test_what_the_kernel_says_of_each_one(self):
        its = insns(USUAL["vrrp"])
        with mock.patch.object(rawsock, "_nl_packets", lambda: [sock(1, its, 0x0800), sock(2, None), sock(3, [], 3, DGRAM), b"xx"]):
            got = rawsock.packet_filters()
        self.assertEqual({i: (e["type"], e["proto"], e["filter"]) for i, e in got.items()}, {1: (RAW, 0x0800, its), 2: (RAW, 0, None), 3: (DGRAM, 3, [])})

    def test_the_verdict(self):
        fixed, packet = insns(FIXED["udp"]), {"type": RAW, "proto": 0, "link": 14}
        for kind, e, own, want in (
                ("packet", {**packet, "filter": fixed}, None, ([0x11223344], False, False)),
                ("packet", {**packet, "filter": []}, {"type": RAW, "ebpf": True}, ([], True, False)),
                ("packet", {**packet, "filter": []}, {"type": RAW, "family": 17, "filter": []}, ([], False, False)),
                ("packet", {**packet, "filter": None}, None, ([], False, True)),                        # no deja leerlo: no se da por bueno
                ("packet", None, None, ([], False, True)),
                ("raw 6", None, {"type": RAW, "family": socket.AF_INET, "filter": []}, ([], False, False))):
            got = rawsock._verdict(kind, e, own, 10)
            self.assertEqual((got["odd"], got["ebpf"], got["unread"]), want, (kind, e))


class Case(base.Told):
    """`its`: (de quién, qué socket, el texto de su filtro). El núcleo los enseña, se leen, y se pregunta qué se dice."""
    def look(self, *its, real=None, minutes=1, **more):
        self.there(*((w, k) for w, k, _f in its), **more)
        msgs = [sock(i, insns(f) if f else f) for i, (_w, _k, f) in enumerate(its)]
        self.dumps = []
        self.verified = real
        for p in (mock.patch.object(rawsock, "_nl_packets", lambda: self.dumps.append(1) or msgs), mock.patch.object(rawsock, "_own_filter", lambda pid, i, fds=None: self.own),
                  mock.patch.object(netroles, "verified", lambda unit, pid: self.verified)):
            p.start()
            self.addCleanup(p.stop)
        here = dict(rawsock._state["now"])
        for _ in range(minutes):
            rawsock._read_filters(here, dict.fromkeys(here))

    own = None

    def said(self, known=(), **k):
        return [(f["sev"], f["item"]) for f in rawsock.findings(list(known), now=NOW, **k)]


for _n in [n for n in dir(base.Told) if n.startswith("test_")]:
    setattr(Case, _n, None)


class Filters(Case):
    def test_a_fixed_value_raises_it(self):
        self.look(("unit:web.service", "packet", FIXED["tcp"]))
        (f,) = rawsock.findings([], now=NOW)
        self.assertEqual((f["sev"], f["item"]), ("high", "unit:web.service packet + unit:web.service packet filter"))
        self.assertIn("Su filtro espera paquetes que llevan un valor fijo que no es de ningún protocolo conocido (0x11223344)", f["detail"])
        known = ["unit:web.service packet"]
        self.assertEqual(self.said(known), [("high", "unit:web.service packet filter")])                 # tener ya el socket no lo hace normal
        self.assertEqual(self.said([], learning=True), [("high", "unit:web.service packet filter")])    # ni que se esté aprendiendo
        self.assertEqual(self.learned, [("raw_sockets", known)])
        self.assertEqual(self.said([*known, "unit:web.service packet filter"]), [])

    def test_the_same_socket_with_a_usual_filter(self):
        self.look(("unit:web.service", "packet", USUAL["what an administrator types"]))
        self.assertEqual((self.said(), self.said(["unit:web.service packet"])), ([("med", "unit:web.service packet")], []))

    def test_one_that_pings(self):
        """Hacer ping no se dice; esperar por ICMP un valor fijo, sí, también desde un contenedor."""
        self.own = {"type": RAW, "family": socket.AF_INET, "filter": []}
        self.look(("unit:web.service", "icmp 1", None), minutes=2)
        self.assertEqual((self.said(), self.said([], learning=True), self.learned), ([], [], []))
        self.own["filter"] = [(0x20, 0, 0, 28), (0x15, 0, 1, 0x11223344), (6, 0, 0, 65535), (6, 0, 0, 0)]
        rawsock._state["filter"].clear()
        self.look(("image:web", "icmp 1", None))
        self.assertEqual(self.said(), [("high", "image:web packet filter")])

    def test_the_one_that_cannot_be_read_is_said(self):
        self.look(("unit:web.service", "packet", None))
        known = ["unit:web.service packet"]
        self.assertEqual(self.said(known), [])                                                            # se mira otra vez al minuto
        rawsock._read_filters({0: "packet"}, {0: None})
        self.assertEqual(self.said(known), [("low", "unit:web.service packet filter unread")])
        self.assertIn("No se pudo leer lo que busca su filtro", rawsock.findings(known, now=NOW)[0]["detail"])

    def test_the_dump_only_when_there_is_a_new_one(self):
        self.look(("unit:web.service", "packet", USUAL["vrrp"]), minutes=30)
        self.assertEqual(len(self.dumps), rawsock.FILTER_LOOKS)
        rawsock._read_filters({0: "packet", 1: "packet"}, {0: None, 1: None})
        self.assertEqual(len(self.dumps), rawsock.FILTER_LOOKS + 1)
        rawsock._read_filters({}, {})
        self.assertEqual(rawsock._state["filter"], {})

    def test_a_filter_changed_later(self):
        """El socket es el de siempre y su filtro ya no: se ve en la pasada lenta, que los lee todos otra vez."""
        self.look(("unit:web.service", "packet", USUAL["what an administrator types"]), minutes=30)
        known, one, n = ["unit:web.service packet"], ({0: "packet"}, {0: None}), len(self.dumps)
        with mock.patch.object(rawsock, "_nl_packets", lambda: self.dumps.append(1) or [sock(0, insns(FIXED["tcp"]))]):
            rawsock._read_filters(*one, rawsock.REREAD_S - 1)
            self.assertEqual((len(self.dumps), self.said(known)), (n, []))
            rawsock._read_filters(*one, rawsock.REREAD_S)
            self.assertEqual((len(self.dumps), self.said(known)), (n + 1, [("high", "unit:web.service packet filter")]))
            rawsock._read_filters(*one, rawsock.REREAD_S + 60)
        self.assertEqual(len(self.dumps), n + 1)

    def test_the_one_that_was_already_unread(self):
        """Uno que no se deja leer y ya estaba cuando Arx llegó se aprende como el socket; el de una sesión, no."""
        egressbook.part("since")["rawsock"] = {"at": NOW - DAY}
        self.look(("unit:web.service", "packet", None), minutes=2)
        self.assertEqual((self.said(), self.learned), ([], [("raw_sockets", ["unit:web.service packet", "unit:web.service packet filter unread"])]))
        self.look(("session:ana", "packet", None), minutes=2, born=1e6 - 60, alone=0.0)
        self.assertEqual([i.rsplit(" + ")[-1] for _s, i in self.said()], ["session:ana /usr/bin/python3 packet filter unread"])

    def test_where_no_socket_can_be_asked(self):
        """Un núcleo que no deja preguntar a ninguno no dice nada de un programa de su paquete; del que no lo es, sí."""
        for who, shipped, want in (("unit:web.service", True, []), ("unit:web.service", None, []),
                                   ("unit:web.service", False, [("low", "unit:web.service packet filter unread")])):
            for barred in (True, False):
                rawsock._state["filter"].clear()
                with mock.patch.object(rawsock, "_barred", return_value=barred), mock.patch.object(rawsock, "_as_shipped", return_value=shipped):
                    self.look((who, "icmp 1", None), minutes=2)
                    self.assertEqual(self.said(), want if barred else [("low", "unit:web.service packet filter unread")], (shipped, barred))

    def test_what_a_person_left_running(self):
        """Lo de una sesión no es de un servicio: vale si es un programa de su paquete y no uno que ejecuta lo que le den."""
        from arx.modules import exeid, provenance
        with mock.patch.object(provenance, "available", return_value=True), mock.patch.object(rawsock, "packaged", return_value=False), \
             mock.patch.object(exeid, "another", return_value=False), \
             mock.patch.object(provenance, "package_of", side_effect=lambda exe: "" if "local" in exe else "pkg"), \
             mock.patch.object(provenance, "intact", side_effect=lambda exe, pkg: exe != "/usr/bin/mtr"):
            for exe, want in (("/usr/bin/ping", True), ("/usr/bin/python3.13", False), ("/usr/bin/perl", False), ("/usr/local/bin/ping", False),
                              ("/usr/bin/mtr", False)):
                self.assertIs(rawsock._as_shipped({"who": "session:ana", "pid": 9, "exe": exe}), want, exe)
                self.assertIs(rawsock._as_shipped({"who": "unit:mine.service", "pid": 9, "exe": exe}), want, exe)
                self.assertIs(rawsock._as_shipped({"who": "image:web", "pid": 9, "exe": exe}), False, exe)      # su ruta es la de dentro

    def test_not_asked_while_nobody_has_it(self):
        """Mientras no se sabe de quién es no se le puede preguntar: esas miradas no cuentan como que no se dejó leer."""
        self.look(("unit:web.service", "icmp 1", None))
        of = rawsock._state["of"].pop(0)
        rawsock._state["filter"].clear()
        for _ in range(5):
            rawsock._read_filters({0: "icmp 1"}, {0: None})
        self.assertEqual((rawsock._state["filter"][0]["n"], self.said()), (0, []))
        rawsock._state["of"][0] = of
        rawsock._read_filters({0: "icmp 1"}, {0: None})
        self.assertEqual(self.said(), [])                                                                 # la primera de verdad
        rawsock._read_filters({0: "icmp 1"}, {0: None})
        self.assertEqual(self.said(), [("low", "unit:web.service packet filter unread")])

    def test_its_descriptors_are_listed_once(self):
        with mock.patch.object(rawsock, "_sockets_of", return_value={}) as listed:
            fds = {}
            for i in (1, 2, 3):
                rawsock._own_filter(7, i, fds)
        listed.assert_called_once_with(7)

    def test_an_ebpf_filter_is_said(self):
        self.own = {"type": RAW, "ebpf": True}
        self.look(("unit:web.service", "packet", ""))
        self.assertIn("Su filtro es un programa eBPF, y no se ve lo que busca", rawsock.findings([], now=NOW)[0]["detail"])


class WhoeverDoesItsJob(Case):
    """Lo que no avisa, y al lado lo mismo cuando no es eso."""

    def test_a_capture_by_an_administrator(self):
        its = ("session:ana", "packet", USUAL["what an administrator types"])
        self.look(its, exe="/usr/bin/tcpdump", born=1e6 - 60)
        self.assertEqual(self.said(), [])
        self.look(its, exe="/usr/bin/tcpdump", born=1e6 - 60, alone=0.0)                                                 # se fue y sigue capturando
        self.assertEqual(self.said(), [("med", "session:ana /usr/bin/tcpdump packet")])

    def service(self, name, kind, flt, sev="med"):
        who = f"unit:{name}.service"
        self.look((who, kind, flt), real=True)
        self.assertEqual(self.said(), [], name)
        self.verified = False                                                                              # se llama igual y no es su programa
        self.assertEqual(self.said(), [(sev, f"{who} {kind}")], name)

    def test_dhcp(self):
        self.service("systemd-networkd", "packet", USUAL["dhcp"])
        self.service("dhcpcd", "packet", USUAL["dhcp"])

    def test_lldp(self):
        self.service("lldpd", "packet", USUAL["lldp"])

    def test_vrrp(self):
        self.own = {"type": RAW, "family": socket.AF_INET, "filter": []}
        self.service("keepalived", "raw 112", USUAL["vrrp"])

    def test_ptp(self):
        self.service("ptp4l", "packet", USUAL["ptp"])

    def test_network_monitors(self):
        self.service("suricata", "packet", USUAL["a monitor"])
        self.service("zeek", "packet", USUAL["a monitor"])

    def test_a_container_network(self):
        """Cilium y Docker: sus programas eBPF, ya usados en la semana de aprendizaje; y los de otro contenedor, no."""
        self.there()
        for name, fn in (("packaged", lambda of: False), ("_gone", lambda of: False)):
            p = mock.patch.object(rawsock, name, fn)
            p.start()
            self.addCleanup(p.stop)
        for who, kind in (("pod:kube-system/cilium", "sk_lookup"), ("unit:docker.service", "socket_filter")):
            rawsock._state["bpf"] = {5: {"type": kind, "wants": [], "of": owned(who), "pin": None, "n": 1, "next": 0}}
            egressbook.part("since")["bpflisten"] = {"at": NOW - DAY}
            self.learned.clear()
            self.assertEqual((self.said(), self.learned), ([], [("raw_sockets", [f"{who} bpf {kind}"])]))
            egressbook.part("since")["bpflisten"] = {"at": NOW - 30 * DAY}
            self.assertEqual(self.said([f"{who} bpf {kind}"]), [])
            rawsock._state["bpf"][6] = {**rawsock._state["bpf"][5], "of": owned("image:other")}
            self.assertEqual(self.said([f"{who} bpf {kind}"]), [("med", f"image:other bpf {kind}")])

    def test_a_container_network_that_changes_its_programs(self):
        """Quien ya llevaba la red de contenedores carga otro programa al actualizarse: es suyo. Si la red no era de aquí, no."""
        self.there()
        mine, item = owned("pod:kube-system/cilium", pid=44), "tcx eth0 cil_from_netdev"
        rawsock._state["bpf"] = {5: {"type": "sk_lookup", "wants": [], "of": mine, "pin": None, "n": 1, "next": 0}}
        egressbook.part("since")["bpflisten"] = {"at": NOW - 30 * DAY}
        for of, network, comm, told in ((mine, [item], "cilium-agent", 0), (mine, [], "cilium-agent", 1), (mine, [item], "other", 1),
                                        (owned("unit:other.service", pid=44), [item], "cilium-agent", 1)):
            rawsock._state["bpf"][5]["of"] = of
            with mock.patch.object(rawsock, "packaged", lambda of: False), mock.patch.object(rawsock, "_owner", lambda pid: mine), \
                    mock.patch.dict(nethooks._now, programs={item: "med"}), mock.patch.dict(nethooks._ids, {item: {9}}, clear=True), \
                    mock.patch.object(rootcheck, "bpf_held", lambda *a, **k: {9: [44]}), mock.patch.object(rootcheck, "_read", lambda *a: comm + "\n"):
                self.assertEqual(len(rawsock.findings([], now=NOW, network=network)), told, (of["who"], network, comm))


class Programs(Case):
    def setUp(self):
        super().setUp()
        self.seen, self.held, self.pins, self.asked = {}, {}, {}, 0
        egressbook.part("since")["bpflisten"] = {"at": NOW - 30 * DAY}

        def held(proc_root="/proc", links=False):
            self.asked += 1
            return self.held

        for obj, name, fn in ((rootcheck, "bpf_held", held), (rootcheck, "bpf_pinned", lambda: self.pins), (rawsock, "_gone", lambda of: False),
                              (rawsock, "_owner", lambda pid: owned(f"unit:s{pid}.service", pid=pid)), (rawsock, "packaged", lambda of: self.real)):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(rootcheck._state, bpf_seen=self.seen)
        p.start()
        self.addCleanup(p.stop)
        self.real = False
        rawsock._state.update(now={}, at=5000.0)

    def scan(self, minutes=1, at=0.0):
        for i in range(minutes):
            rawsock._scan_bpf(at + 60.0 * i)

    def test_who_loaded_it(self):
        self.seen.update({1: {"type": "socket_filter"}, 2: {"type": "sk_skb"}, 3: {"type": "kprobe"}, 4: {"type": "xdp"}})
        self.held = {1: [10], 2: [10]}
        self.scan(30)
        self.assertEqual(self.asked, 1)                                                                   # sabido el dueño, no se busca más
        (f,) = rawsock.findings([], now=NOW)
        self.assertEqual((f["sev"], f["item"]), ("med", "unit:s10.service bpf sk_skb + unit:s10.service bpf socket_filter"))
        self.real = True
        self.assertEqual(self.said(), [])
        self.real = None                                                                                    # aún no se sabe
        self.assertEqual(self.said(), [])
        rawsock._state["at"] += rawsock.DOUBT_S
        self.assertEqual(len(self.said()), 1)

    def test_the_one_no_process_has(self):
        self.seen.update({1: {"type": "sk_lookup"}, 2: {"type": "socket_filter", "wants": [0x11223344]}})
        self.pins = {1: "/sys/fs/bpf/x"}
        self.scan()
        self.assertEqual(self.said(), [("med", "pinned:/sys/fs/bpf/x bpf sk_lookup")])
        self.scan(10, at=60.0)
        self.assertEqual(self.said(), [("high", "nobody bpf socket_filter"), ("med", "pinned:/sys/fs/bpf/x bpf sk_lookup")])
        self.seen.clear()
        self.scan()
        self.assertEqual((rawsock._state["bpf"], self.said()), ({}, []))

    def test_whose_the_ones_of_the_network_are(self):
        self.held, self.pins, self.real = {1: [10], 2: [11]}, {3: "/sys/fs/bpf/tc/x"}, True
        self.assertEqual(rawsock.loaded_by({1, 2}), ("unit:s10.service (python3), unit:s11.service (python3)", True))
        self.assertEqual(rawsock.loaded_by({1, 3}), ("unit:s10.service (python3), /sys/fs/bpf/tc/x", False))
        self.assertEqual(rawsock.loaded_by(set()), ("", False))


class Packaged(unittest.TestCase):
    def test_only_a_service_or_the_first_process(self):
        with mock.patch.object(provenance, "available", lambda: True), mock.patch.object(provenance, "package_of", lambda p: "systemd"), \
                mock.patch.object(provenance, "intact", lambda p, pkg: True), mock.patch.object(netroles, "verified", lambda unit, pid: unit == "a.service"):
            self.assertEqual([rawsock.packaged(owned(w, pid=p)) for w, p in (("unit:a.service", 5), ("unit:b.service", 5), ("image:a", 5), ("uid:root", 5),
                                                                            ("unit:init.scope", 1))], [True, False, False, False, True])
        with mock.patch.object(provenance, "available", lambda: False):
            self.assertIsNone(rawsock.packaged(owned("unit:a.service", pid=2 ** 30)))                      # ya no está

    def test_a_system_without_a_package_database(self):
        root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1, 0, 0, 0))
        paths = {"a.service": "/usr/lib/systemd/system/a.service", "mine.service": "/etc/systemd/system/mine.service"}
        with mock.patch.object(provenance, "available", lambda: False), mock.patch.object(sdbus, "show", lambda unit, keys: {"FragmentPath": paths.get(unit)}), \
                mock.patch.object(fusefence, "stat_proc_exe", lambda pid: self.st), mock.patch.object(rawsock, "_gone", lambda of: self.gone):
            self.gone = False
            for st, who, exe, pid, want in (
                    (root, "unit:a.service", "/usr/bin/a", 5, True), (root, "unit:mine.service", "/usr/bin/a", 5, False),
                    (root, "unit:a.service", "/usr/local/bin/a", 5, False), (root, "unit:a.service", "/opt/a", 5, False),
                    (root, "image:a", "/usr/bin/a", 5, False), (root, "unit:init.scope", "/usr/lib/systemd/systemd", 1, True),
                    (os.stat_result((0o100777, *root[1:])), "unit:a.service", "/usr/bin/a", 5, False),
                    (None, "unit:a.service", "/usr/bin/a", 5, False),                                      # lo sirve otro programa
                    (os.stat_result((*root[:4], 1000, *root[5:])), "unit:a.service", "/usr/bin/a", 5, False)):
                self.st = st
                self.assertIs(rawsock.packaged({**owned(who, pid=pid), "exe": exe}), want, (who, exe, st))
            self.gone, self.st = True, None
            self.assertIsNone(rawsock.packaged(owned("unit:a.service", pid=5)))                            # se fue mientras se miraba


class InAContainer(unittest.TestCase):
    def test_its_dump_is_asked_from_inside(self):
        rawsock.reset()
        self.addCleanup(rawsock.reset)
        asked = []
        with mock.patch.object(flowwatch, "in_netns", lambda pid, fn: asked.append(pid)), mock.patch.object(rawsock, "packet_filters", lambda: {}):
            rawsock._read_filters({1: "packet"}, {1: 90})
        self.assertEqual((asked, rawsock._state["filter"][1]["unread"]), ([90], True))


if __name__ == "__main__":
    unittest.main()

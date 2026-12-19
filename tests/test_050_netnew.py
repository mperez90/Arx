"""v0.1.0 · fase 5 · W4: cada conexión saliente nueva despierta al guardián (NFLOG con deduplicación y tasa en el kernel).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import dnswatch, netnew  # noqa: E402


def nflog(prefix: bytes) -> bytes:
    """Un mensaje NFLOG con su prefijo (nlmsghdr + nfgenmsg + atributo)."""
    val = prefix + b"\0"
    attr = struct.pack("=HH", 4 + len(val), dnswatch.NFULA_PREFIX) + val
    attr += b"\0" * ((-len(attr)) % 4)
    body = struct.pack("=BBH", 2, 0, 0) + attr
    return struct.pack("=IHHII", 16 + len(body), (dnswatch.NFNL_SUBSYS_ULOG << 8) | dnswatch.NFULNL_MSG_PACKET, 0, 0,
                       0) + body


class Rules(unittest.TestCase):
    def test_everything_once_and_then_nothing(self):
        text = netnew.rules_text("table inet arx {\n chain output {\n }\n}\n")
        self.assertIn("add set inet arx seen_new4 { typeof meta skuid . ip daddr . tcp dport; flags timeout, dynamic;",
                      text)
        self.assertIn("add set inet arx seen_new6 { typeof meta skuid . ip6 daddr", text)
        rule4 = next(line for line in text.splitlines() if "@seen_new4 limit" in line)
        # el límite antes de anotar: lo que no se registra no queda como visto
        self.assertLess(rule4.index("limit rate"), rule4.index("update @seen_new4"))
        self.assertIn("meta skuid . ip daddr . tcp dport", rule4)            # el usuario en la clave
        self.assertIn('log prefix "arxnew:" group 8', rule4)
        self.assertIn("ct state new", rule4)
        self.assertIn("tcp flags & (fin | syn | rst | ack) == syn", rule4)   # H7: solo el SYN que abre
        present = ("set seen_new4 {\n set seen_new6 {\n"
                   'tcp flags & (fin | syn | rst | ack) == syn meta skuid . ip daddr . tcp dport != @seen_new4 limit '
                   'rate 20/second log prefix "arxnew:" group 8\n'
                   'tcp flags syn / fin,syn,rst,ack meta skuid . ip6 daddr . tcp dport != @seen_new6 limit rate '
                   '20/second log prefix "arxnew:" group 8\n')
        self.assertEqual(netnew.rules_text(present), "")

    def test_the_old_destination_only_rules_are_retired(self):
        """Lab de red: con solo el destino en la clave y una hora, una segunda reverse shell al mismo C2 (de otro
        proceso u otro usuario) no despertaba a Arx: esperaba al barrido (23 s)."""
        old = ("set seen_out4 { # handle 30\n set seen_out6 { # handle 31\n"
               'ip daddr . tcp dport != @seen_out4 limit rate 20/second update @seen_out4 { ip daddr . tcp dport } '
               'log prefix "arxnew:" group 8 # handle 40\n'
               'ip6 daddr . tcp dport != @seen_out6 limit rate 20/second update @seen_out6 { ip6 daddr . tcp dport } '
               'log prefix "arxnew:" group 8 # handle 41\n')
        text = netnew.rules_text(old)
        lines = text.splitlines()
        self.assertEqual(lines[:4], ["delete rule inet arx output handle 40", "delete rule inet arx output handle 41",
                                     "delete set inet arx seen_out4", "delete set inet arx seen_out6"])
        self.assertTrue(any("@seen_new4" in x for x in lines))
        self.assertEqual(netnew.SEEN_TTL, "10m")


class Reader(unittest.TestCase):
    def test_parse_counts_only_ours(self):
        data = nflog(b"arxnew:") + nflog(b"arxdns:x.service") + nflog(b"arxnew:")
        self.assertEqual(netnew.parse(data), 2)
        self.assertEqual(netnew.parse(b"\x00" * 10), 0)

    def test_an_egress_cut_notice_is_told_apart(self):
        """rc7: el aviso de corte de salida (`arxegr:`) no es una conexión nueva: solo despierta al vigía de salida."""
        data = nflog(b"arxegr:") + nflog(b"arxnew:") + nflog(b"arxegr:")
        evs, egress = netnew.scan(data)
        self.assertEqual((len(evs), egress), (1, 2))
        self.assertEqual(netnew.parse(data), 1)

    def test_the_listener_tells_the_egress_watch_at_once(self):
        told = []

        class Sock:
            def __init__(self):
                self.left = [nflog(b"arxegr:")]

            def recv(self, n):
                if self.left:
                    return self.left.pop()
                netnew._stop.set()
                raise netnew.socket.timeout()
        netnew._stop.clear()
        self.addCleanup(netnew._stop.clear)
        self.addCleanup(netnew._egress_listeners.clear)
        netnew.on_egress(lambda: told.append(1))
        netnew.on_egress(lambda: 1 / 0)   # un oyente roto no para la escucha
        woken = []
        netnew._listen(Sock(), woken.append)
        self.assertEqual(told, [1])
        self.assertEqual(woken, [])   # no es una conexión nueva: el barrido no despierta por esto

    def test_wakes_at_most_every_gap(self):
        class Sock:
            def __init__(self):
                self.left = [nflog(b"arxnew:")] * 30

            def recv(self, n):
                if self.left:
                    return self.left.pop()
                netnew._stop.set()
                raise netnew.socket.timeout()
        wakes = []
        netnew._stop.clear()
        with mock.patch.object(netnew, "WAKE_GAP_S", 3600):
            t = threading.Thread(target=netnew._listen, args=(Sock(), wakes.append))
            t.start()
            t.join(5)
        self.assertEqual(wakes, ["conn"])
        self.assertGreaterEqual(netnew.status()["events"], 30)

    def test_first_wake_right_after_boot(self):
        """CI, 2026-12-08: con `last_wake = 0.0`, un host con menos de WAKE_GAP_S de reloj monótono (recién
        arrancado) no despertaba nunca en el primer aviso."""
        class Sock:
            def __init__(self):
                self.left = [nflog(b"arxnew:")]

            def recv(self, n):
                if self.left:
                    return self.left.pop()
                netnew._stop.set()
                raise netnew.socket.timeout()
        wakes = []
        netnew._stop.clear()
        with mock.patch.object(netnew, "WAKE_GAP_S", 3600), mock.patch.object(netnew.time, "monotonic", lambda: 12.0):
            netnew._listen(Sock(), wakes.append)
        self.assertEqual(wakes, ["conn"])


class LightSweep(unittest.TestCase):
    def test_a_connection_wake_is_a_light_sweep(self):
        from arx.modules import guard
        with mock.patch.object(guard.events, "check", lambda e: (True, None)), \
                mock.patch.object(guard.burst, "due", lambda: False):
            now = time.monotonic()
            self.assertFalse(guard._needs_full(["conn", "conn"], now))
            self.assertTrue(guard._needs_full(["conn", "port"], now))
            self.assertTrue(guard._needs_full(["file"], now))


if __name__ == "__main__":
    unittest.main()

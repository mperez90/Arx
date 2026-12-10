"""rc10 · la vista desde fuera (4b): el servidor declara sus puertos en el latido firmado y el testigo llama a todos
desde fuera; un puerto que contesta sin estar declarado es una puerta trasera que un rootkit esconde por dentro.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import outscan, sensors, witness  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402
from test_030_witness import Base  # noqa: E402

ADDR = "203.0.113.5"
TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0
   2: 0500A8C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 0
   3: 00000000:01BB 0A0B0C0D:D431 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0
"""
TCP6 = """  sl  local_address                         remote_address                        st tx_queue rx_queue
   0: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 00000000:00000000 0
   1: 00000000000000000000000000000000:01BD 00000000000000000000000000000000:0000 0A 00000000:00000000 0
"""
RULESET = """table ip nat {
	chain DOCKER {
		iifname != "docker0" tcp dport 8080 counter dnat to 172.17.0.2:80
		iifname != "docker0" tcp dport { 9000, 9001 } dnat to 172.17.0.3:9000
		tcp dport 30000-30002 dnat to 10.0.0.9
		udp dport 53 dnat to 172.17.0.4:53
		tcp dport 22 accept
	}
}"""


class Declared(unittest.TestCase):
    def test_listeners_without_loopback(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "net").mkdir()
            (Path(d) / "net" / "tcp").write_text(TCP)
            (Path(d) / "net" / "tcp6").write_text(TCP6)
            self.assertEqual(outscan.proc_listeners(d), {22, 8080, 445})   # ni 3306 en 127.0.0.1 ni 5432 en ::1
        self.assertIsNone(outscan.proc_listeners("/nonexistent"))

    def test_dnat_ports(self):
        self.assertEqual(outscan.dnat_ports(RULESET), {8080, 9000, 9001, 30000, 30001, 30002})

    def test_clean_declared_never_trusts_the_shape(self):
        self.assertIsNone(outscan.clean_declared({"tcp": "22", "addrs": []}))
        got = outscan.clean_declared({"tcp": [22, 0, 70000, "x", 22, 443], "addrs": ["1.2.3.4", "nope", "::1"]})
        self.assertEqual(got, {"tcp": [22, 443], "addrs": ["1.2.3.4", "::1"]})

    def test_only_an_address_the_server_has(self):
        decl = {"tcp": [22], "addrs": [ADDR, "2001:db8::5"]}
        self.assertTrue(outscan.scannable(ADDR, decl))
        self.assertTrue(outscan.scannable("::ffff:" + ADDR, decl))
        self.assertTrue(outscan.scannable("2001:db8::5", decl))
        self.assertFalse(outscan.scannable("198.51.100.1", decl))      # NAT: sería el router, no el servidor
        self.assertFalse(outscan.scannable("127.0.0.1", {"tcp": [], "addrs": ["127.0.0.1"]}))
        self.assertFalse(outscan.scannable(None, decl))


class RealScan(unittest.TestCase):
    def test_connect_scan_sees_what_listens(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        free = closed.getsockname()[1]
        closed.close()
        self.assertEqual(outscan.scan("127.0.0.1", [port, free], timeout=1.0), {port})


class FromOutside(Base):
    def hidden(self):
        return [t for t in self.alerts if "/tcp" in t]

    def setUp(self):
        super().setUp()
        self.decl = {"tcp": [22, 445], "addrs": [ADDR]}
        p = mock.patch.object(outscan, "declared", lambda *a, **k: dict(self.decl))
        p.start()
        self.addCleanup(p.stop)
        self.open = {22, 445}
        self.scans = []

    def route(self, url, pin, path, obj, timeout=10):
        obj = json.loads(json.dumps(obj))
        status, out = (self.w.pair(obj, "192.0.2.1") if path == "/v1/pair" else self.w.beat(obj, ADDR))
        return {**out, "_status": status, "ok": out.get("ok", status == 200), "_peer": "192.0.2.80"}

    def scan(self, addr, ports):
        ports = list(ports)
        self.scans.append((addr, len(ports)))
        return {p for p in self.open if p in ports}

    def beat(self, dt=60):
        self.clock.t += dt
        witness.set_source("service")
        witness.beat_once()

    def first_scan(self):
        self.beat()
        self.clock.t += ws.SCAN_FIRST_S[1] + 1
        return self.w.scan_round(self.scan)

    def test_declared_ports_and_where_from_are_kept(self):
        aid = self.pair()
        self.beat()
        a = self.w.agents[aid]
        self.assertEqual(a["ports"], {"tcp": [22, 445], "addrs": [ADDR]})
        self.assertEqual(a["addr"], ADDR)

    def test_nothing_hidden_nothing_said(self):
        self.pair()
        self.assertEqual(self.first_scan(), 0)
        self.assertEqual(self.scans, [(ADDR, 65535)])
        self.assertEqual(self.hidden(), [])

    def test_a_hidden_port_is_confirmed_after_a_new_beat_then_alerted(self):
        aid = self.pair()
        self.open.add(31337)
        self.assertEqual(self.first_scan(), 0)                        # sospecha, sin aviso todavía
        self.assertEqual(self.w.agents[aid]["outscan"]["suspect"]["ports"], [31337])
        self.assertEqual(self.w.scan_round(self.scan), 0)            # sin latido nuevo no se confirma
        self.assertEqual(len(self.scans), 1)
        self.beat()
        self.assertEqual(self.w.scan_round(self.scan), 1)
        self.assertEqual(self.scans[-1], (ADDR, 1))                   # solo ese puerto
        self.assertIn("31337/tcp", self.texts())
        self.assertIn("port-ok", self.texts())
        self.assertNotIn("suspect", self.w.agents[aid]["outscan"])

    def test_a_port_that_opened_after_the_beat_and_is_declared_next_is_fine(self):
        self.pair()
        self.open.add(8443)
        self.first_scan()
        self.decl["tcp"].append(8443)                                 # el servicio nuevo ya sale en el latido
        self.beat()
        self.assertEqual(self.w.scan_round(self.scan), 0)
        self.assertEqual(self.hidden(), [])

    def test_a_port_that_closed_again_is_fine(self):
        self.pair()
        self.open.add(40000)
        self.first_scan()
        self.open.discard(40000)
        self.beat()
        self.assertEqual(self.w.scan_round(self.scan), 0)

    def test_port_ok_silences_it(self):
        aid = self.pair()
        self.assertEqual(ws.set_port_ok("casa", 31337, base=self.d / "w") or ws.set_port_ok(aid, 31337,
                                                                                            base=self.d / "w"),
                         self.w.agents[aid]["host"])
        self.open.add(31337)
        self.first_scan()
        self.assertEqual(self.hidden(), [])
        self.assertNotIn("suspect", self.w.agents[aid]["outscan"])

    def test_behind_nat_it_is_not_scanned(self):
        aid = self.pair()
        self.decl["addrs"] = ["10.0.0.5"]
        self.first_scan()
        self.assertEqual(self.scans, [])
        self.assertEqual(self.w.agents[aid]["outscan"]["skip"], "nat")

    def test_the_server_does_not_take_its_witness_scan_for_an_attack(self):
        self.pair()
        self.beat()
        self.assertIn("192.0.2.80", witness.peer_ips())
        with mock.patch.object(sensors, "_scan_from_nft", return_value={"192.0.2.80": set(range(1, 200)),
                                                                        "198.51.100.66": set(range(1, 200))}):
            sensors._scan_read.update(at=None, nft=False)
            got = sensors.detect_port_scan(now=1.0)
        self.assertEqual([e["target"]["ip"] for e in got], ["198.51.100.66"])

    def test_only_the_service_beat_declares(self):
        witness.set_source("cli")
        self.addCleanup(witness.set_source, "service")
        self.assertNotIn("ports", witness.build())
        witness.set_source("service")
        self.assertEqual(witness.build()["ports"]["tcp"], [22, 445])


if __name__ == "__main__":
    unittest.main()

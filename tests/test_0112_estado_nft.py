"""0.1.2 · pista «estado» · 04-M1: restore_kernel_blocks, renew_native y la reconciliación leen la tabla de Arx UNA vez
(`nft -j list table inet arx`) en vez de lanzar un `nft get element` por bloqueo. La salida JSON de prueba es la de un
nft 1.1.3 real (Debian 13), copiada tal cual; la frontera con el kernel es lo único simulado.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import response  # noqa: E402

# nft 1.1.3 (Debian 13, kernel 6.12): `nft -j list table inet arx` con un elemento de cada forma que usa Arx
REAL = {"nftables": [
    {"metainfo": {"version": "1.1.3", "release_name": "Commodore Bullmoose #4", "json_schema_version": 1}},
    {"table": {"family": "inet", "name": "arx", "handle": 1}},
    {"set": {"family": "inet", "name": "block_ipv4", "table": "arx", "type": "ipv4_addr", "handle": 1,
             "flags": ["timeout"], "elem": [{"elem": {"val": "198.51.100.1", "timeout": 3660, "expires": 3659}},
                                            "198.51.100.2"]}},
    {"set": {"family": "inet", "name": "block_ipv6", "table": "arx", "type": "ipv6_addr", "handle": 2,
             "flags": ["timeout"], "elem": [{"elem": {"val": "2001:db8::1", "timeout": 3660, "expires": 3659}}]}},
    {"set": {"family": "inet", "name": "c2_out4", "table": "arx", "type": ["ipv4_addr", "inet_service"], "handle": 3,
             "flags": ["timeout"], "elem": [{"elem": {"val": {"concat": ["185.199.100.66", 4444]}, "timeout": 604800,
                                                      "expires": 604799}}]}},
    {"set": {"family": "inet", "name": "block_net4", "table": "arx", "type": "ipv4_addr", "handle": 4,
             "flags": ["interval", "timeout"],
             "elem": [{"elem": {"val": "10.9.9.9", "timeout": 300, "expires": 299}},
                      {"elem": {"val": {"prefix": {"addr": "77.239.124.0", "len": 24}}, "timeout": 86460,
                                "expires": 86459}}]}},
    {"set": {"family": "inet", "name": "block_tcp", "table": "arx", "type": "inet_service", "handle": 5,
             "flags": ["timeout"], "elem": [{"elem": {"val": 8080, "timeout": 3660, "expires": 3659}}]}},
]}


class Canon(unittest.TestCase):
    """Las claves de netlink, como las da el kernel para cada set de Arx, y el JSON de un set de intervalos."""

    def test_netlink_keys_of_every_set_arx_checks(self):
        import ipaddress
        import struct
        ip4 = ipaddress.IPv4Address("198.51.100.1").packed
        ip6 = ipaddress.IPv6Address("2001:db8::1").packed
        port = struct.pack("!H", 4444)
        cases = {
            ("block_ipv4", ip4): "198.51.100.1", ("block_ipv6", ip6): "2001:db8::1",
            ("scan_block4", ip4): "198.51.100.1", ("tarpit6", ip6): "2001:db8::1",
            ("c2_out4", ip4 + port + b"\0\0"): "198.51.100.1 . 4444",
            ("c2_out6", ip6 + port + b"\0\0"): "2001:db8::1 . 4444",
            ("block_tcp", struct.pack("!H", 8080)): "8080", ("block_udp", struct.pack("!H", 53) + b"\0\0"): "53",
        }
        for (name, key), want in cases.items():
            self.assertEqual(response._decode_key(name, key), want, name)
        self.assertIsNone(response._decode_key("block_ipv4", ip6))          # otro tamaño: no se adivina
        self.assertIsNone(response._decode_key("fl_rate4", ip4))            # un medidor: nunca se lee
        for rv in ({"tool": "nft_ip", "ip": "2001:0db8:0:0::1"}, {"tool": "nft_c2", "ip": "198.51.100.1", "port": 4444},
                   {"tool": "nft", "port": 8080, "proto": "tcp"}):
            name, element = response._element_of(rv)
            self.assertIn(response._nft_canon(element), {response._decode_key(name, k) for (n, k) in cases if n == name})

    def test_an_interval_set_by_json_of_that_set_only(self):
        data = {"nftables": [s for s in REAL["nftables"] if (s.get("set") or {}).get("name") == "block_net4"]}
        calls = []

        def run(argv, **kw):
            calls.append(list(argv))
            return mock.Mock(returncode=0, stdout=json.dumps(data), stderr="")
        with mock.patch.object(response.subprocess, "run", run):
            v = response._NftView()
            self.assertTrue(v.has(*response._element_of({"tool": "nft_net", "net": "77.239.124.0/24"})))
            self.assertTrue(v.has(*response._element_of({"tool": "nft_net", "net": "10.9.9.9/32"})))
            self.assertFalse(v.has(*response._element_of({"tool": "nft_net", "net": "77.239.125.0/24"})))
        self.assertEqual(calls, [["nft", "-j", "list", "set", "inet", "arx", "block_net4"]])


class OneRead(unittest.TestCase):
    N = 50

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.calls, self.locked_during = [], []
        self.kernel = set()
        self.json_ok = True
        self.netlink = []
        test = self

        def set_elements(name, table="arx", family=1):
            import ipaddress as _ip
            test.netlink.append(name)
            test.locked_during.append((["netlink", name], config.holds("state")))
            if not test.json_ok:
                return None   # el kernel no contesta como se espera: elemento a elemento
            return [{"key": _ip.ip_address(ip).packed} for ip in sorted(test.kernel)] if name == "block_ipv4" else []
        from arx.modules import nftnl
        p = mock.patch.object(nftnl, "set_elements", set_elements)
        p.start()
        self.addCleanup(p.stop)

        def fake_run(argv, **kw):
            argv = list(argv)
            test.calls.append(argv)
            test.locked_during.append((argv[:3], config.holds("state")))
            if argv[:3] == ["nft", "-j", "list"]:
                if not test.json_ok:
                    return mock.Mock(returncode=1, stdout="", stderr="JSON support not compiled-in")
                elems = [{"elem": {"val": ip, "timeout": 3660, "expires": 3000}} for ip in sorted(test.kernel)]
                data = {"nftables": [{"set": {"family": "inet", "name": "block_ipv4", "table": "arx",
                                              "type": "ipv4_addr", "elem": elems}}]}
                return mock.Mock(returncode=0, stdout=json.dumps(data), stderr="")
            if argv[:3] == ["nft", "get", "element"]:
                return mock.Mock(returncode=0 if argv[-1].strip("{} ") in test.kernel else 1, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")
        for obj, name, value in ((response.subprocess, "run", fake_run), (response, "_is_linux_root", lambda: True),
                                 (response, "_nft_available", lambda: True), (response, "_nft_setup", lambda: True),
                                 (response, "_never_block_ips", lambda: set()), (response, "ensure_permanent",
                                                                                 lambda now=None: 0),
                                 (response, "upgrade_blocks", lambda now=None: {}),
                                 (response, "lift_untouchable", lambda now=None: [])):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        now = response._now()
        self.ips = [f"198.51.100.{i + 1}" for i in range(self.N)]
        response._save_blocks([{"fp": f"b{i}", "revert": {"tool": "nft_ip", "ip": ip}, "applied_at": response._iso(now),
                                "expires_at": response._iso(now + timedelta(hours=2))}
                               for i, ip in enumerate(self.ips)])

    def count(self, prefix):
        return sum(1 for c in self.calls if c[:len(prefix)] == prefix)

    def test_restore_reads_the_table_once_instead_of_once_per_block(self):
        self.kernel = set(self.ips[2:])          # faltan dos
        found = response.restore_kernel_blocks()
        self.assertEqual(self.netlink, ["block_ipv4"])                 # una lectura, de ese set solo
        self.assertEqual(self.count(["nft", "-j", "list"]), 0)          # nunca la tabla entera (revisión I)
        self.assertLessEqual(self.count(["nft", "get", "element"]), 2)   # solo lo que falta se mira otra vez, bajo cerrojo
        self.assertEqual(self.count(["nft", "add", "element"]), 2)
        self.assertEqual(found["kind"], "firewall_reset")

    def test_without_netlink_it_asks_element_by_element_as_before(self):
        self.json_ok = False
        self.kernel = set(self.ips)
        self.assertIsNone(response.restore_kernel_blocks())
        self.assertEqual(self.count(["nft", "get", "element"]), self.N)

    def test_renewals_read_once_and_run_outside_the_state_lock(self):
        now = response._now()
        response._save_blocks([{"fp": f"p{i}", "decision": "pending", "expires_at": None,
                                "native_until": response._iso(now + timedelta(days=1)),
                                "revert": {"tool": "nft_ip", "ip": ip}, "applied_at": response._iso(now)}
                               for i, ip in enumerate(self.ips)])
        self.kernel = set(self.ips)
        self.assertEqual(response.renew_native(now), self.N)
        self.assertEqual(self.netlink, ["block_ipv4"])
        self.assertEqual(self.count(["nft", "-j", "list"]), 0)
        self.assertEqual(self.count(["nft", "get", "element"]), 0)
        self.assertFalse([c for c, held in self.locked_during if held], "nada de nft con el cerrojo de estado")
        self.assertTrue(all(b["native_until"] > response._iso(now + timedelta(days=6))
                            for b in response._load_blocks()))


if __name__ == "__main__":
    unittest.main()

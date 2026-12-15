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
    def view(self, data):
        v = response._NftView()
        with mock.patch.object(response.subprocess, "run",
                               lambda a, **k: mock.Mock(returncode=0, stdout=json.dumps(data), stderr="")):
            v._load()
        return v

    def test_every_form_arx_uses_is_recognized(self):
        v = self.view(REAL)
        for rv in ({"tool": "nft_ip", "ip": "198.51.100.1"}, {"tool": "nft_ip", "ip": "198.51.100.2"},
                   {"tool": "nft_ip", "ip": "2001:0db8:0:0::1"}, {"tool": "nft_c2", "ip": "185.199.100.66", "port": 4444},
                   {"tool": "nft_net", "net": "77.239.124.0/24"}, {"tool": "nft_net", "net": "10.9.9.9/32"},
                   {"tool": "nft", "port": 8080, "proto": "tcp"}):
            self.assertTrue(v.has(*response._element_of(rv)), rv)
        for rv in ({"tool": "nft_ip", "ip": "198.51.100.3"}, {"tool": "nft_c2", "ip": "185.199.100.66", "port": 4445},
                   {"tool": "nft_net", "net": "77.239.125.0/24"}, {"tool": "nft_scan", "ip": "198.51.100.1"}):
            self.assertFalse(v.has(*response._element_of(rv)), rv)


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
        test = self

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
        self.assertEqual(self.count(["nft", "-j", "list"]), 1)
        self.assertLessEqual(self.count(["nft", "get", "element"]), 2)   # solo lo que falta se mira otra vez, bajo cerrojo
        self.assertEqual(self.count(["nft", "add", "element"]), 2)
        self.assertEqual(found["kind"], "firewall_reset")

    def test_without_json_it_asks_element_by_element_as_before(self):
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
        self.assertEqual(self.count(["nft", "-j", "list"]), 1)
        self.assertEqual(self.count(["nft", "get", "element"]), 0)
        self.assertFalse([c for c, held in self.locked_during if held], "nada de nft con el cerrojo de estado")
        self.assertTrue(all(b["native_until"] > response._iso(now + timedelta(days=6))
                            for b in response._load_blocks()))


if __name__ == "__main__":
    unittest.main()

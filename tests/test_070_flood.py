"""B1: una inundación se frena en el host sin cortar a los legítimos. En el núcleo, por origen (conexiones nuevas por
segundo y abiertas a la vez); SYN cookies y conntrack desde /proc; y la capa 7 desde los registros del servidor web,
solo contra una inundación con forma de tal y confirmada por el núcleo."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import flood, response  # noqa: E402

ST = flood.settings({})


def flat(cmds):
    return [" ".join(c) for c in cmds]


class Settings(unittest.TestCase):
    def test_defaults_bounds_and_allow(self):
        st = flood.settings({"flood": {"new_per_s": 5, "concurrent": 500, "http_rps": True,
                                       "allow": ["203.0.113.0/24", "nope", "2001:db8::1"]}})
        self.assertEqual((st["new_per_s"], st["concurrent"], st["http_rps"]), (100, 500, 20))   # 5 < 10: fuera
        self.assertEqual(st["allow"], ["203.0.113.0/24", "2001:db8::1/128"])
        self.assertFalse(flood.settings({"flood": {"enabled": False}})["enabled"])


class Rules(unittest.TestCase):
    def test_observe_only_marks(self):
        rules = flat(flood.rule_cmds(ST, enforce=False))
        self.assertEqual(len(rules), 4)
        self.assertFalse(any(r.endswith("drop") for r in rules))
        self.assertIn('comment "arx-flood:observe:100:200:300:5"', rules[0])
        self.assertIn("ip saddr != @flood_ok4 update @fl_rate4 { ip saddr limit rate over 100/second burst 200 "
                      "packets } update @flood_r4 { ip saddr }", rules[0])
        self.assertIn("add @fl_conc6 { ip6 saddr ct count over 300 } update @flood_c6", rules[3])

    def test_enforce_throttles_without_cutting(self):
        rules = flat(flood.rule_cmds(ST, enforce=True))
        drops = [r for r in rules if r.endswith("drop")]
        self.assertEqual(len(drops), 4)
        self.assertTrue(all("ct state new" in r for r in drops))       # lo ya abierto sigue
        self.assertIn("ip saddr @flood_r4 ct state new update @fl_thr4 { ip saddr limit rate over 5/second burst 10 "
                      "packets } drop", drops[0])

    def test_allowlist_collapses_and_keeps_private_nets(self):
        nets = flood.allow_nets(ST, ["10.1.2.3", "198.51.100.7", "2001:db8::/32"])
        self.assertIn("10.0.0.0/8", nets[4])
        self.assertNotIn("10.1.2.3/32", nets[4])                        # ya dentro de 10/8: sin solapes para nft
        self.assertIn("198.51.100.7/32", nets[4])
        self.assertIn("2001:db8::/32", nets[6])


class Ensure(unittest.TestCase):
    def setUp(self):
        self.addCleanup(flood._state.update, dict(flood._state))
        flood._state["allow_sig"] = None
        self.ran = []

    def run_nft(self, cmds):
        self.ran.append(flat(cmds))
        return True

    def listing(self, mode, with_jumps=True):
        chain = f'chain flood_in {{\n\t\tct state new comment "{flood.marker(ST, mode)}"\n\t}}'
        jumps = "jump flood_in" if with_jumps else ""
        return (f"table inet arx {{\n\tset fl_rate4 {{\n\t}}\n\tchain input {{\n\t\t{jumps}\n\t}}\n"
                f"\tchain forward {{\n\t\t{jumps}\n\t}}\n\t{chain}\n}}")

    def test_fresh_table_gets_sets_chain_jumps_rules_and_allowlist(self):
        self.assertTrue(flood.ensure(True, ST, ["198.51.100.7"], listing="table inet arx {\n}", run=self.run_nft))
        cmds = self.ran[0]
        self.assertTrue(any(c.startswith("nft add set inet arx fl_rate4") for c in cmds))
        self.assertIn("nft add chain inet arx flood_in", cmds)
        self.assertIn("nft add rule inet arx input jump flood_in", cmds)
        self.assertIn("nft add rule inet arx forward jump flood_in", cmds)
        self.assertTrue(any("198.51.100.7/32" in c and c.startswith("nft add element inet arx flood_ok4") for c in cmds))

    def test_in_place_nothing_runs_and_a_mode_change_rebuilds(self):
        flood.ensure(True, ST, [], listing=self.listing(True), run=self.run_nft)   # la lista blanca, la primera vez
        self.ran.clear()
        self.assertTrue(flood.ensure(True, ST, [], listing=self.listing(True), run=self.run_nft))
        self.assertEqual(self.ran, [])
        flood.ensure(False, ST, [], listing=self.listing(True), run=self.run_nft)
        cmds = self.ran[0]
        self.assertIn("nft flush chain inet arx flood_in", cmds)
        self.assertFalse(any(c.endswith("drop") for c in cmds))

    def test_a_new_ssh_session_refreshes_the_allowlist(self):
        flood.ensure(True, ST, [], listing=self.listing(True), run=self.run_nft)
        self.ran.clear()
        flood.ensure(True, ST, ["192.0.2.50"], listing=self.listing(True), run=self.run_nft)
        self.assertTrue(any("192.0.2.50/32" in c for c in self.ran[0]))


class Flagged(unittest.TestCase):
    def test_reads_both_sets_and_both_families(self):
        sets = {"flood_r4": [{"key": bytes([203, 0, 113, 9])}], "flood_c6": [{"key": bytes(15) + b"\x01"}],
                "flood_r6": [], "flood_c4": None}
        self.assertEqual(flood.flagged(read=lambda name: sets.get(name)), [("203.0.113.9", "rate"), ("::1", "concurrent")])

    def test_sweep_reports_once_and_never_the_admin(self):
        self.addCleanup(flood._state["reported"].clear)
        flood._state["reported"].clear()
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_nft_available", lambda: True), \
                mock.patch.object(response, "ssh_session_peers", lambda: {"198.51.100.7"}), \
                mock.patch.object(flood, "ensure", lambda *a, **k: True), \
                mock.patch.object(flood, "kernel_pressure", lambda now: []), \
                mock.patch.object(flood, "flagged", lambda: [("203.0.113.9", "rate"), ("198.51.100.7", "rate")]), \
                mock.patch("arx.modules.recon.local_ips", lambda: ["192.0.2.1"]):
            out = flood.sweep(True, {}, now=1000.0)
            self.assertEqual([(f["kind"], f["target"]["ip"], f["target"]["throttled"]) for f in out],
                             [("flood", "203.0.113.9", True)])
            self.assertIn("el núcleo la frena a 5 conexiones nuevas por segundo", out[0]["detail"])
            self.assertEqual(flood.sweep(True, {}, now=1100.0), [])     # la misma, otra vez: no


class Reverted(unittest.TestCase):
    def test_what_you_undid_leaves_the_kernel_and_is_not_reported(self):
        self.addCleanup(flood._state.update, dict(flood._state))
        flood._state.update(reported={}, reverted=set())
        ensured, unmarked = [], []
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_nft_available", lambda: True), \
                mock.patch.object(response, "ssh_session_peers", lambda: set()), \
                mock.patch.object(flood, "ensure", lambda e, st, allow: ensured.append(set(allow)) or True), \
                mock.patch.object(flood, "kernel_pressure", lambda now: []), \
                mock.patch.object(flood, "_unmark", lambda ips: unmarked.append(set(ips))), \
                mock.patch.object(flood, "_reverted", lambda ip: ip == "45.33.32.9"), \
                mock.patch.object(flood, "flagged", lambda: [("45.33.32.9", "concurrent"), ("45.33.32.10", "rate")]), \
                mock.patch("arx.modules.recon.local_ips", lambda: []):
            out = flood.sweep(True, {}, now=1000.0)
        self.assertEqual([f["target"]["ip"] for f in out], ["45.33.32.10"])
        self.assertEqual(unmarked, [{"45.33.32.9"}])
        self.assertIn("45.33.32.9", ensured[-1])                        # y a la lista blanca del núcleo
        self.assertEqual(flood._state["reverted"], {"45.33.32.9"})


class Pressure(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(flood._state.update, dict(flood._state))
        flood._state.update(netstat=None, reported={})
        os.makedirs(os.path.join(self.d, "sys/net/ipv4"))
        os.makedirs(os.path.join(self.d, "sys/net/netfilter"))
        self.ns = os.path.join(self.d, "netstat")

    def write(self, cookies, qdrop, syncookies=1, ct=(10, 1000)):
        with open(self.ns, "w") as f:
            f.write("TcpExt: SyncookiesSent SyncookiesRecv TCPReqQFullDrop\n"
                    f"TcpExt: {cookies} 0 {qdrop}\nIpExt: InNoRoutes\nIpExt: 0\n")
        for name, v in (("net/ipv4/tcp_syncookies", syncookies), ("net/netfilter/nf_conntrack_count", ct[0]),
                        ("net/netfilter/nf_conntrack_max", ct[1])):
            with open(os.path.join(self.d, "sys", name), "w") as f:
                f.write(f"{v}\n")

    def check(self, now):
        return flood.kernel_pressure(now, netstat=self.ns, proc_sys=os.path.join(self.d, "sys"))

    def test_syn_flood_absorbed_and_with_cookies_off(self):
        self.write(0, 0)
        self.assertEqual(self.check(0), [])                            # la primera lectura solo fija
        self.write(5000, 0)
        out = self.check(30)
        self.assertEqual([(f["sev"], f["target"]["what"]) for f in out], [("med", "syn_absorbed")])
        self.write(5000, 4000, syncookies=0)
        out = self.check(60)
        self.assertEqual([(f["sev"], f["target"]["what"]) for f in out], [("high", "syn")])

    def test_conntrack_almost_full(self):
        self.write(0, 0, ct=(950, 1000))
        out = self.check(0)
        self.assertEqual([f["target"]["what"] for f in out], ["conntrack"])
        self.assertIn("nf_conntrack_max=2000", out[0]["why"])


class _HttpBase(unittest.TestCase):
    def setUp(self):
        self.addCleanup(flood._http.clear)
        self.addCleanup(flood._state.update, dict(flood._state))
        flood._http.clear()
        flood._state["reported"] = {}

    def feed(self, ip, n, path="/login", status="200", t0=1000.0, span=30.0):
        for i in range(n):
            flood.http_line(f'{ip} - - [09/Dec/2026:10:00:00 +0000] "GET {path}?q={i} HTTP/1.1" {status} 512 "-" "x"',
                            now=t0 + span * i / max(1, n))


class Http(_HttpBase):
    def test_a_flood_shaped_and_confirmed_is_throttled(self):
        self.feed("45.33.32.9", 3000)                                  # 100 req/s a la misma ruta
        out = flood.http_findings(ST, now=1030.0, peers={"45.33.32.9"})
        self.assertEqual([(f["sev"], f["target"]["shaped"], "unverified" in f["target"]) for f in out],
                         [("high", True, False)])
        self.assertIn("/login: 100 %", out[0]["detail"])

    def test_a_backlog_counts_by_the_time_of_each_line(self):
        """Revisión de código: con la hora del barrido, 10 min de un monitor a 1 req/s leídos de golpe tras un reinicio
        eran 40 req/s y se frenaba al monitor."""
        from datetime import datetime, timezone
        end = datetime(2026, 12, 9, 17, 10, tzinfo=timezone.utc).timestamp()
        for i in range(600):
            ts = datetime.fromtimestamp(end - 600 + i, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
            flood.http_line(f'45.33.32.9 - - [{ts}] "GET /health HTTP/1.1" 200 2 "-" "monitor"', now=end)
        self.assertEqual(flood.http_findings(ST, now=end, peers={"45.33.32.9"}), [])
        self.assertLessEqual(flood._http["45.33.32.9"]["n"], 61)
        self.assertEqual(flood._log_time("09/Dec/2026:12:00:00 -0500"), flood._log_time("09/Dec/2026:17:00:00 +0000"))
        self.assertIsNone(flood._log_time("x"))

    def test_slow_clients_and_allowlisted(self):
        self.feed("45.33.32.9", 100)                                   # 3 req/s
        self.feed("45.33.33.200", 3000, status="404")
        self.assertEqual(flood.http_findings(ST, now=1030.0, allowed=["45.33.33.0/24"], peers={"45.33.33.200"}), [])


class HttpForged(_HttpBase):
    def test_a_crawler_a_forged_header_and_private_addresses_are_not(self):
        for i in range(3000):
            flood.http_line(f'45.33.32.7 - - [x] "GET /page/{i} HTTP/1.1" 200 1 "-" "bot"', now=1000.0 + i / 100)
        self.feed("45.33.32.9", 3000)
        self.feed("10.0.0.5", 3000)
        out = {f["target"]["ip"]: f for f in flood.http_findings(ST, now=1030.0, peers={"45.33.32.7"})}
        self.assertEqual(set(out), {"45.33.32.7", "45.33.32.9"})
        self.assertEqual((out["45.33.32.7"]["sev"], out["45.33.32.7"]["target"]["shaped"]), ("low", False))
        self.assertEqual((out["45.33.32.9"]["sev"], out["45.33.32.9"]["target"].get("unverified")), ("low", True))


class Response(unittest.TestCase):
    def test_kinds_are_wired(self):
        from arx.ai import verdict
        from arx.modules import attack
        self.assertEqual(response._PLAN["flood"][0], 1)
        self.assertEqual(attack.technique_ids("flood"), ["T1498", "T1499"])
        self.assertIn("block_origin", verdict.KIND_ACTIONS["flood"])

    def test_revert_lifts_exactly_that_mark(self):
        self.assertEqual(response._revert_argv({"tool": "nft_flood", "ip": "203.0.113.9", "set": "flood_r"}),
                         ["nft", "delete", "element", "inet", "arx", "flood_r4", "{ 203.0.113.9 }"])
        self.assertIsNone(response._revert_argv({"tool": "nft_flood", "ip": "203.0.113.9", "set": "block_ipv4"}))

    def test_an_unconfirmed_http_flood_is_only_told(self):
        f = {"kind": "flood", "target": {"what": "http", "ip": "203.0.113.9", "shaped": True, "unverified": True}}
        with mock.patch.object(response.subprocess, "run", side_effect=AssertionError("no debe tocar nft")):
            self.assertEqual(response._flood_response(f, f["target"], {})[1], None)


if __name__ == "__main__":
    unittest.main()

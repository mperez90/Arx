"""0.1.2 · lim-red, L2-8: la memoria de pares entrantes, la de puertos públicos y la de flujos (netnew) sobreviven a un
reinicio de Arx (en disco, acotadas y validadas al recargar), y «flujo compartido» mira también conntrack (los
contenedores con su red pasan por FORWARD y no tienen socket en el espacio de red del host)."""
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx import config  # noqa: E402
from arx.modules import ctdump, netnew, response  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

NOW = 1_765_400_000.0


def _isolate(test):
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "config")

    def restore():
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    test.addCleanup(restore)


class InboundAndPublicSurvive(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        for m in (response._inbound, response._public):
            m.clear()
        self.addCleanup(response._inbound.clear)
        self.addCleanup(response._public.clear)

    def test_a_balancer_seen_for_hours_is_still_known_after_a_restart(self):
        response._inbound["8.8.8.8"] = {"first": NOW - 3600, "last": NOW - 60, "sweeps": 40}
        response._public[443] = {f"8.{i}.3.0/24": NOW - 100 for i in range(4)}
        response.save_net_memory(NOW)
        response._inbound.clear()
        response._public.clear()
        response.load_net_memory(NOW + 30)
        self.assertTrue(response._handshaked_before("8.8.8.8", NOW + 30))
        self.assertEqual(response.public_ports({}, now=NOW + 30), [443])
        mode = os.stat(config.state_dir() / "netmemory.json").st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_what_comes_back_is_validated(self):
        config.state_dir().mkdir(parents=True, exist_ok=True)
        bad = {"v": 1, "at": NOW, "inbound": {"not-an-ip": {"first": 1, "last": 2, "sweeps": 3},
                                              "8.8.4.4": {"first": "x", "last": NOW, "sweeps": 2},
                                              "9.9.9.9": {"first": NOW - 9 * 86400, "last": NOW - 8 * 86400,
                                                          "sweeps": 9},
                                              "1.1.1.1": {"first": NOW - 900, "last": NOW - 10, "sweeps": 5}},
               "public": {"99999": {"8.1.1.0/24": NOW}, "80": {"nope": NOW, "8.2.2.0/24": NOW}}}
        config.write_json(config.state_dir() / "netmemory.json", bad)
        response.load_net_memory(NOW)
        self.assertEqual(sorted(response._inbound), ["1.1.1.1"])      # el viejo caduca; lo raro fuera
        self.assertEqual(response._public, {80: {"8.2.2.0/24": NOW}})

    def test_the_file_is_bounded(self):
        for i in range(response.INBOUND_MAX + 500):
            response._inbound[f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}"] = {"first": NOW, "last": NOW,
                                                                                "sweeps": 1}
        response.save_net_memory(NOW)
        data = json.loads((config.state_dir() / "netmemory.json").read_text())
        self.assertLessEqual(len(data["inbound"]), response.INBOUND_MAX)


class FlowsSurvive(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        with netnew._recent_lock:
            netnew._recent.clear()
            netnew._first.clear()
        self.addCleanup(lambda: (netnew._recent.clear(), netnew._first.clear()))

    def test_first_seen_and_recent_come_back(self):
        now = time.time()
        netnew.remember(33, "45.9.148.99", 443, now - 5000)
        netnew.remember(33, "45.9.148.99", 443, now - 10)
        netnew.save_memory(now)
        netnew._recent.clear()
        netnew._first.clear()
        netnew.load_memory(now + 5)
        self.assertAlmostEqual(netnew.first_seen(33, "45.9.148.99", 443, now + 5), now - 5000, places=0)
        self.assertIn(("45.9.148.99", 443), netnew.destinations(33, now - 60))

    def test_bad_entries_are_dropped(self):
        config.state_dir().mkdir(parents=True, exist_ok=True)
        now = time.time()
        config.write_json(config.state_dir() / "netnew.json",
                          {"v": 1, "recent": {"33": [["1.2.3.4", 443, now], ["x", 1, now], ["5.6.7.8", 70000, now]],
                                              "abc": [["1.2.3.4", 443, now]]},
                           "first": {"33": [["1.2.3.4", 443, now - 10, now], ["1.2.3.4", "443", 1, 2]]}})
        netnew.load_memory(now)
        self.assertEqual(netnew.destinations(33, now - 60), [("1.2.3.4", 443)])
        self.assertIsNotNone(netnew.first_seen(33, "1.2.3.4", 443, now))


def _nla(typ, payload, nested=False):
    t = typ | (ctdump.NLA_F_NESTED if nested else 0)
    raw = struct.pack("=HH", 4 + len(payload), t) + payload
    return raw + b"\0" * ((4 - len(raw) % 4) % 4)


def _ct_msg(src, dst, sport, dport, state=3, assured=True):
    ip = _nla(ctdump.CTA_TUPLE_IP, _nla(ctdump.CTA_IP_V4_SRC, socket.inet_aton(src)) +
              _nla(ctdump.CTA_IP_V4_DST, socket.inet_aton(dst)), True)
    proto = _nla(ctdump.CTA_TUPLE_PROTO, _nla(ctdump.CTA_PROTO_NUM, b"\x06") +
                 _nla(ctdump.CTA_PROTO_SRC_PORT, struct.pack("!H", sport)) +
                 _nla(ctdump.CTA_PROTO_DST_PORT, struct.pack("!H", dport)), True)
    body = struct.pack("=BBH", 2, 0, 0) + _nla(ctdump.CTA_TUPLE_ORIG, ip + proto, True) + \
        _nla(ctdump.CTA_STATUS, struct.pack("!I", ctdump.IPS_ASSURED if assured else 0)) + \
        _nla(ctdump.CTA_PROTOINFO, _nla(ctdump.CTA_PROTOINFO_TCP, _nla(ctdump.CTA_PROTOINFO_TCP_STATE,
                                                                        bytes([state])), True), True)
    return struct.pack("=IHHII", 16 + len(body), (ctdump.NFNL_SUBSYS_CTNETLINK << 8) | 0, 2, 1, 0) + body


@_fakeproc.isolated
class Conntrack(unittest.TestCase):
    def test_netlink_dump_is_parsed(self):
        data = _ct_msg("172.17.0.5", "45.9.148.99", 40000, 443) + struct.pack("=IHHII", 16, ctdump.NLMSG_DONE, 2, 1, 0)
        flows, done = ctdump.parse_netlink(data)
        self.assertTrue(done)
        self.assertEqual(flows[0]["src"], "172.17.0.5")
        self.assertEqual((flows[0]["dst"], flows[0]["dport"], flows[0]["state"], flows[0]["assured"]),
                         ("45.9.148.99", 443, "ESTABLISHED", True))

    def test_proc_line_is_parsed(self):
        fl = ctdump.parse_proc_line("ipv4     2 tcp      6 431999 ESTABLISHED src=172.17.0.5 dst=45.9.148.99 "
                                    "sport=40000 dport=443 src=45.9.148.99 dst=10.0.0.4 sport=443 dport=40000 "
                                    "[ASSURED] mark=0 zone=0 use=2")
        self.assertEqual((fl["src"], fl["dst"], fl["dport"], fl["state"], fl["assured"], fl["rdst"]),
                         ("172.17.0.5", "45.9.148.99", 443, "ESTABLISHED", True, "10.0.0.4"))
        self.assertTrue(fl["replied"])
        udp = "ipv4 2 udp 17 29 src=172.17.0.5 dst=45.9.148.99 sport=4000 dport=1194 {}src=45.9.148.99 dst=172.17.0.5 " \
              "sport=1194 dport=4000 mark=0 use=2"
        self.assertEqual([(f["replied"], f["assured"]) for f in map(ctdump.parse_proc_line, (udp.format(""),
                         udp.format("[UNREPLIED] ")))], [(True, False), (False, False)])

    def test_a_container_flow_makes_a_c2_shared(self):
        # un contenedor (172.17.0.5, por FORWARD) usa ese destino: cortarlo para todo el host lo cortaría a él
        _isolate(self)
        flows = [{"proto": "tcp", "state": "ESTABLISHED", "src": "172.17.0.5", "dst": "45.9.148.99", "sport": 40000,
                  "dport": 443, "assured": True, "mark": 0}]
        with mock.patch.object(ctdump, "flows", lambda *a, **k: flows), \
                mock.patch.object(response.recon, "connection_owners", lambda *a, **k: []), \
                mock.patch.object(response.recon, "local_ips", lambda *a, **k: {"10.0.0.4", "127.0.0.1"}), \
                mock.patch.object(response, "_never_block_ips", lambda: set()), \
                mock.patch.object(response.selfnet, "untouchable", lambda ip, min_seen=1: None):
            why, scopable = response._c2_keep("45.9.148.99", 443, 1002, [777], None, True)
        self.assertIsNotNone(why)
        self.assertTrue(scopable)   # el corte por cuenta (salida, meta skuid) no toca lo que va por FORWARD


@_fakeproc.isolated
class ContainerReverseShell(unittest.TestCase):
    """Revisión #2 (regresión de W2): la reverse shell de un contenedor bridge va por FORWARD; su PROPIO flujo no es
    «otro que comparte el destino» y se vuelve a cortar para todo el host. Lo que otro contenedor comparte de verdad,
    solo para las direcciones del actor, en FORWARD."""
    C2, PORT = "45.9.148.66", 4444   # global (198.51.100.0/24 es de documentación: cut_c2 no corta eso)

    def setUp(self):
        _isolate(self)
        self.flows = [{"proto": "tcp", "state": "ESTABLISHED", "src": "172.17.0.5", "dst": self.C2, "sport": 51000,
                       "dport": self.PORT, "assured": True}]
        self.puts = []
        from arx.modules import containers
        for obj, name, value in (
                (ctdump, "flows", lambda *a, **k: self.flows),
                (response.recon, "connection_owners", lambda *a, **k: []),
                (response.recon, "local_ips", lambda *a, **k: ["10.0.2.15", "172.17.0.1", "127.0.0.1"]),
                (response, "_untouchable_peer", lambda ip: None),
                (response.selfnet, "arx_destination", lambda ip: False),
                (containers, "addresses", lambda pid: ["172.17.0.5"] if pid == 4242 else []),
                (response, "_nft_available", lambda: True), (response, "_nft_setup", lambda: True),
                (response, "_nft_put", lambda n, e, t: (self.puts.append((n, e)) or
                                                       type("R", (), {"returncode": 0, "stderr": ""})())),
                (response, "register_block", lambda *a, **k: None), (response, "record", lambda *a, **k: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_its_own_forwarded_flow_does_not_make_it_shared(self):
        self.assertIsNone(response.c2_keep_reason(self.C2, self.PORT, 0, [4242], since=None, proven=True))
        response.cut_c2(self.C2, self.PORT, "ctr", ttl_min=None, uid=0, pids=[4242], proven=True)
        self.assertEqual(self.puts, [("c2_out4", f"{self.C2} . {self.PORT}")])   # para todo el host, FORWARD incluido

    def test_shared_with_another_container_is_cut_for_the_actor_addresses(self):
        self.flows.append({"proto": "tcp", "state": "ESTABLISHED", "src": "172.17.0.9", "dst": self.C2,
                           "sport": 52000, "dport": self.PORT, "assured": True})
        response.cut_c2(self.C2, self.PORT, "ctr", ttl_min=None, uid=0, pids=[4242], proven=True)
        self.assertEqual(self.puts, [("c2s_out4", f"172.17.0.5 . {self.C2} . {self.PORT}")])
        rv = {"tool": "nft_c2s", "ip": self.C2, "port": self.PORT, "src": "172.17.0.5"}
        self.assertEqual(response._revert_argv(rv)[-1], f"{{ 172.17.0.5 . {self.C2} . {self.PORT} }}")
        self.assertTrue(response._never_lift({"revert": rv}))


if __name__ == "__main__":
    unittest.main()

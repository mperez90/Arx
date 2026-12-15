"""0.1.2 · lim-red, L2-9: lo que solo tiene SYN no deja sin servicio a un visitante real cuya IP alguien falsificó.

El set de escaneo ya cortaba solo lo NUEVO (y las respuestas pasaban: revisión S7). Pero un escaneo falsificado con la
IP de un cliente de la web dejaba a ese cliente sin poder entrar en la web 60 min. synproxy lo resolvería, pero exige
`nf_conntrack_tcp_loose=0` en todo el host y rompe el NAT con estado (los puertos publicados por Docker): radio de daño
de todo el servidor. Aquí: el set de escaneo (y el «tarpit» de un escaneo) dejan pasar lo nuevo a los puertos PÚBLICOS
del host (los que reciben conexiones completadas desde muchas redes, o los configurados): el escáner no sigue mapeando
lo que no es público y el visitante real sigue entrando."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import response  # noqa: E402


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
    response._public.clear()
    response._public_udp.clear()
    response._public_synced.update(ports=None, epoch=None)


class PublicPorts(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        response._public.clear()
        self.addCleanup(response._public.clear)

    def _sweep(self, conns, now):
        with mock.patch.object(response.recon, "collect_ports",
                               lambda: [{"proto": "tcp", "local": "0.0.0.0:443"}, {"proto": "tcp", "local": "0.0.0.0:22"},
                                        {"proto": "tcp", "local": "0.0.0.0:5432"}]), \
                mock.patch.object(response.recon, "collect_connections", lambda: conns):
            response.note_inbound_peers(now)

    def test_a_port_reached_from_many_networks_is_public(self):
        conns = [{"state": "ESTABLISHED", "local_port": 443, "remote_ip": f"8.{i}.3.4"} for i in range(5)]
        conns += [{"state": "ESTABLISHED", "local_port": 5432, "remote_ip": "10.0.0.5"},
                  {"state": "ESTABLISHED", "local_port": 22, "remote_ip": "8.8.8.8"}]
        self._sweep(conns, 1000.0)
        self.assertEqual(response.public_ports({}, now=1000.0), [443])

    def test_one_network_with_many_addresses_does_not_make_it_public(self):
        conns = [{"state": "ESTABLISHED", "local_port": 22, "remote_ip": f"8.8.8.{i}"} for i in range(20)]
        self._sweep(conns, 1000.0)
        self.assertEqual(response.public_ports({}, now=1000.0), [])

    def test_configured_public_ports_count(self):
        self.assertEqual(response.public_ports({"public_ports": [80, "443", "x", 70000]}), [80, 443])


class ScanRules(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.calls, self.listing = [], "table inet arx {\n chain input {\n }\n chain forward {\n }\n}\n"
        test = self

        def fake_run(argv, **kw):
            test.calls.append(" ".join(argv) + (" <<< " + kw["input"] if kw.get("input") else ""))
            if argv[:5] == ["nft", "add", "set", "inet", "arx"]:   # el núcleo ya tiene el set
                test.listing = test.listing.replace("table inet arx {\n", f"table inet arx {{\n set {argv[5]} {{\n }}\n", 1)

            class R:
                stderr = ""
                stdout = test.listing if "list" in argv else ""
                returncode = 0
            return R()
        for obj, name, value in ((response.subprocess, "run", fake_run), (response, "_nft_setup", lambda: True)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_new_scan_rules_let_public_ports_through(self):
        self.assertTrue(response._nft_setup_scan())
        self.assertTrue(any("add set inet arx pub_ports" in c for c in self.calls))
        tcp = [c for c in self.calls if "@scan_block4" in c and "tcp flags" in c]
        # revisión #11: el puerto ORIGINAL (antes del DNAT de Docker), no el del contenedor
        self.assertTrue(tcp and all("ct original proto-dst != @pub_ports" in c for c in tcp), tcp)
        udp = [c for c in self.calls if "@scan_block4" in c and "l4proto udp" in c]
        self.assertTrue(udp and all("ct original proto-dst != @pub_udp ct state new drop" in c for c in udp), udp)
        self.assertTrue(any("add set inet arx pub_udp" in c for c in self.calls))
        self.assertTrue(any("meta l4proto != { tcp, udp } ct state new drop" in c for c in self.calls))
        self.assertTrue(any("flush set inet arx pub_ports" in c for c in self.calls), self.calls)   # al momento

    def test_old_scan_rules_are_replaced_by_handle(self):
        self.listing = ("table inet arx {\n set pub_ports {\n type inet_service\n }\n chain input {\n"
                        "  ip saddr @scan_block4 tcp flags & (syn | ack) == syn ct state new drop # handle 41\n"
                        "  ip saddr @scan_block4 meta l4proto != tcp ct state new drop # handle 42\n }\n"
                        " chain forward {\n }\n}\n")
        response._nft_setup_scan()
        self.assertTrue(any(c.endswith("delete rule inet arx input handle 41") for c in self.calls), self.calls)
        self.assertTrue(any("ct original proto-dst != @pub_ports" in c for c in self.calls))

    def test_rules_by_container_port_are_replaced_by_handle(self):
        # las de L2-9 (`tcp dport`, sin pub_udp) también se cambian
        self.listing = ("table inet arx {\n set pub_ports {\n type inet_service\n }\n chain input {\n"
                        "  ip saddr @scan_block4 tcp dport != @pub_ports tcp flags & (syn | ack) == syn ct state new "
                        "drop # handle 51\n  ip saddr @scan_block4 meta l4proto != tcp ct state new drop # handle 52\n"
                        " }\n chain forward {\n }\n}\n")
        response._nft_setup_scan()
        for h in ("51", "52"):
            self.assertTrue(any(c.endswith(f"delete rule inet arx input handle {h}") for c in self.calls), self.calls)

    def test_the_public_set_is_synced(self):
        self.listing = ("table inet arx {\n set pub_ports {\n type inet_service\n }\n"
                        " set pub_udp {\n type inet_service\n }\n}\n")
        with mock.patch.object(response, "public_ports", lambda cfg=None, udp=False: [51820] if udp else [80, 443]), \
                mock.patch.object(response, "_nft_setup_scan", lambda: True):
            self.assertTrue(response.sync_public_ports({}))
        script = next(c for c in self.calls if "flush set inet arx pub_ports" in c)
        self.assertIn("add element inet arx pub_ports { 80, 443 }", script)
        self.assertIn("add element inet arx pub_udp { 51820 }", script)


class PublicFromConntrack(unittest.TestCase):
    """Revisión #11: un puerto publicado por Docker (DNAT) y uno UDP se aprenden de los flujos ASEGURADOS de conntrack."""

    def setUp(self):
        _isolate(self)

    def _flow(self, src, dport, proto="tcp", rsrc=None, assured=True):
        return {"proto": proto, "src": src, "dst": "203.0.113.10", "sport": 40000, "dport": dport,
                "rsrc": rsrc or "203.0.113.10", "rdst": src, "rsport": dport, "rdport": 40000, "assured": assured}

    def test_a_docker_published_port_and_a_udp_service_become_public(self):
        flows = [self._flow(f"8.8.{i}.1", 8080, rsrc="172.17.0.2") for i in range(4)]       # DNAT al contenedor
        flows += [self._flow(f"9.9.{i}.1", 51820, proto="udp") for i in range(4)]           # WireGuard en escucha
        flows += [self._flow(f"7.7.{i}.1", 9999, rsrc="172.17.0.3", assured=False) for i in range(9)]   # solo SYN
        flows += [self._flow(f"6.6.{i}.1", 5432) for i in range(9)]   # sin DNAT: lo dicen los sockets, no esto
        response.note_public_conntrack(1000.0, flows=flows, udp_listening={51820})
        self.assertEqual(response.public_ports({}, now=1000.0), [8080])
        self.assertEqual(response.public_ports({}, now=1000.0, udp=True), [51820])

    def test_spoofed_udp_without_a_listener_is_not_public(self):
        flows = [self._flow(f"8.8.{i}.1", 123, proto="udp") for i in range(9)]
        response.note_public_conntrack(1000.0, flows=flows, udp_listening=set())
        self.assertEqual(response.public_ports({}, now=1000.0, udp=True), [])


class TarpitModeForAScan(unittest.TestCase):
    def test_a_scan_in_tarpit_mode_goes_to_the_scan_set(self):
        _isolate(self)
        seen = []
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "_nft_available", lambda: True),
                                 (response, "_scan_block", lambda f, ip, fam, ttl: (seen.append(ip) or ("ok", {}))),
                                 (response, "_nft_setup", lambda: True)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        response._execute_tier1({"kind": "port_scan", "target": {"ip": "8.8.4.4"}}, {"ip_response": "tarpit"})
        self.assertEqual(seen, ["8.8.4.4"])


if __name__ == "__main__":
    unittest.main()

"""0.1.3: los puertos de la web son los de siempre y los que atiende de verdad un servidor web conocido, los mismos para
quien cuenta conexiones (webrce) y para quien busca los procesos que la sirven (webworkers)."""
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import recon, webports, webrce, webworkers  # noqa: E402

IP = "198.51.100.7"


def sock(port, *pids, proto="tcp", host="0.0.0.0"):
    return {"proto": proto, "local": f"{host}:{port}", "process": "users:((" + "),(".join(
        f'"x",pid={p},fd=3' for p in pids) + "))"}


class Base(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        self.owner = {}

    def run_as(self, pid, exe, uid=0, mode=0o100755):
        os.mkdir(os.path.join(self.proc, str(pid)))
        os.symlink(exe, os.path.join(self.proc, str(pid), "exe"))
        self.owner[os.path.join(self.proc, str(pid), "exe")] = types.SimpleNamespace(st_uid=uid, st_mode=mode)

    def host(self, *ports):
        real = webports.served
        for target, name, value in (
                (recon, "collect_ports", lambda: list(ports)),
                (webports, "served", lambda its=None: real(its, self.proc, self.owner.__getitem__))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)


class Ports(Base):
    def test_where_a_known_web_server_listens(self):
        self.run_as(10, "/usr/sbin/nginx")
        self.run_as(11, "/usr/bin/caddy")
        self.host(sock(8081, 9, 10), sock(9443, 11, host="[::]"), sock(8443, 11, proto="udp"), sock(4433, 11, proto="udp"))
        self.assertEqual(webports.ports(), webports.USUAL | {8081, 9443})

    def test_another_program_or_only_its_name(self):
        self.run_as(10, "/usr/bin/redis-server")
        self.run_as(11, "/tmp/nginx")                          # el nombre, desde otro sitio
        self.run_as(12, "/usr/local/bin/nginx", uid=1001)      # de una cuenta, no de root
        self.run_as(13, "/usr/sbin/nginx (deleted)")
        self.host(sock(7000, 10), sock(7001, 11), sock(7002, 12), sock(7003, 13), sock(7004, 99), sock(7005))
        self.assertEqual(webports.ports(), webports.USUAL)

    def test_what_a_proxy_forwards_that_is_not_the_web(self):
        self.run_as(10, "/usr/sbin/haproxy")
        self.host(sock(3306, 10), sock(22, 10), sock(8404, 10))
        self.assertEqual(webports.ports(), webports.USUAL | {8404})

    def test_without_the_sockets_the_usual_ones(self):
        with mock.patch.object(recon, "collect_ports", mock.Mock(side_effect=OSError("no ss"))):
            self.assertEqual(webports.ports(), webports.USUAL)


class WhoUsesThem(Base):
    def setUp(self):
        super().setUp()
        self.run_as(10, "/usr/sbin/nginx")
        self.run_as(20, "/usr/bin/node")
        self.host(sock(8081, 10), sock(3000, 20), sock(22, 30))

    def test_the_connections_with_the_web(self):
        ct = os.path.join(self.proc, "nf_conntrack")
        with open(ct, "w", encoding="ascii") as f:
            for port in (8081, 80, 3000, 22):                 # 3000 es de una aplicación y 22 de sshd
                f.write(f"ipv4 2 tcp 6 431999 ESTABLISHED src={IP} dst=10.0.0.4 sport=5555 dport={port} src=10.0.0.4 "
                        f"dst={IP} sport={port} dport=5555 [ASSURED] mark=0 use=1\n")
        self.assertEqual(webrce.established(IP, conntrack=ct), 2)
        conns = [{"remote_ip": IP, "local_port": p, "state": "ESTABLISHED"} for p in (8081, 3000, 22)]
        self.assertEqual(webrce.established(IP, conntrack=ct + "-", conns=conns), 1)
        self.assertEqual(webrce.kernel_budget(
            IP, socks=[{"dst": IP, "sport": 8081, "dport": 5555, "data_segs_in": 3},
                       {"dst": IP, "sport": 22, "dport": 5556, "data_segs_in": 9}],
            flows=[{"proto": "tcp", "src": IP, "dport": 8081, "sport": 5557, "state": "TIME_WAIT"},
                   {"proto": "tcp", "src": IP, "dport": 3000, "sport": 5558, "state": "TIME_WAIT"}]), 4)

    def test_the_processes_that_serve_it(self):
        self.addCleanup(webworkers._listening.__setitem__, "any", {})
        self.assertEqual(webworkers._listeners(), {10, 20})
        self.assertEqual(webworkers._listening["any"], {10: {8081}, 20: {3000}, 30: {22}})


if __name__ == "__main__":
    unittest.main()

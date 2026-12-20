"""v0.1.0 · W2 · red de los contenedores.

Un contenedor con red bridge tiene su propio espacio de red: /proc/net/tcp del host no muestra sus conexiones, y una
reverse shell dentro de él no se veía. Se lee una vez por espacio de red (con tope) y los inodos de socket, únicos en
todo el sistema, la unen a su proceso igual que en el host.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import recon, sensors  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _row(sl, local, remote, st, inode):
    return f"   {sl}: {local} {remote} {st} 00000000:00000000 00:00000000 00000000     0        0 {inode} 1\n"


# 0.0.0.0:80 en escucha · 172.17.0.2:80 ← 172.17.0.1:50000 (entrante) · 172.17.0.2:45000 → 203.0.113.5:4444 (saliente)
CTR_TCP = (HEADER + _row(0, "00000000:0050", "00000000:0000", "0A", "100")
           + _row(1, "020011AC:0050", "010011AC:C350", "01", "101")
           + _row(2, "020011AC:AFC8", "057100CB:115C", "01", "102"))


class NetnsRead(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        for pid, ns in (("self", "net:[4026531840]"), ("11", "net:[4026531840]"), ("10", "net:[4026532999]"),
                        ("12", "net:[4026532999]")):
            os.makedirs(os.path.join(self.proc, pid, "ns"))
            os.symlink(ns, os.path.join(self.proc, pid, "ns", "net"))
        os.makedirs(os.path.join(self.proc, "10", "net"))
        with open(os.path.join(self.proc, "10", "net", "tcp"), "w") as f:
            f.write(CTR_TCP)
        p = mock.patch.object(recon, "PROC_ROOT", self.proc)
        p.start()
        self.addCleanup(p.stop)

    def test_one_reader_per_foreign_network_namespace(self):
        got = recon.other_netns()
        self.assertEqual(set(got), {"net:[4026532999]"})  # el de Arx (self, 11) no se lee aparte
        self.assertIn(got["net:[4026532999]"], (10, 12))

    def test_container_connections_are_read_and_marked(self):
        with mock.patch.object(recon, "other_netns", return_value={"net:[4026532999]": 10}):
            rows = [c for c in recon.collect_connections(all_netns=True) if c.get("netns")]
        by_inode = {c["inode"]: c for c in rows}
        self.assertEqual(set(by_inode), {"101", "102"})
        self.assertTrue(by_inode["101"]["inbound"])
        self.assertFalse(by_inode["102"]["inbound"])
        self.assertEqual((by_inode["102"]["remote_ip"], by_inode["102"]["remote_port"]), ("203.0.113.5", 4444))

    def test_without_the_flag_nothing_changes(self):
        with mock.patch.object(recon, "other_netns", side_effect=AssertionError("no debe leerse")):
            self.assertFalse(any(c.get("netns") for c in recon.collect_connections()))

    def test_the_number_of_namespaces_read_is_capped(self):
        for i in range(20, 30):
            os.makedirs(os.path.join(self.proc, str(i), "ns"))
            os.symlink(f"net:[9{i}]", os.path.join(self.proc, str(i), "ns", "net"))
        with mock.patch.object(recon, "NETNS_MAX", 3):
            self.assertEqual(len(recon.other_netns()), 3)


SCAN = {"stdio": {}, "ptmx": set(), "pts": set()}


def _conn(exe, ip, port, *, pid=4242, inode="102", netns="net:[4026532999]", inbound=False, local=45000):
    return {"proto": "tcp", "local_port": local, "remote_ip": ip, "remote_port": port, "state": "ESTABLISHED",
            "inode": inode, "pid": pid, "exe": exe, "netns": netns, "inbound": inbound}


@_fakeproc.isolated
class ReverseShellInAContainer(unittest.TestCase):
    def detect(self, rows, scan=SCAN):
        return sensors.detect_reverse_shell(owners=rows, listen_ports=set(), scan=scan)

    def test_a_shell_calling_out_to_the_internet_from_a_container_is_seen(self):
        out = self.detect([_conn("/bin/sh", "203.0.113.5", 4444)])
        self.assertEqual([(f["kind"], f["sev"], f["target"]["ip"]) for f in out],
                         [("reverse_shell", "crit", "203.0.113.5")])

    def test_a_healthcheck_between_containers_is_not(self):
        self.assertEqual(self.detect([_conn("/usr/bin/nc", "172.17.0.3", 5432)]), [])

    def test_inbound_to_the_container_s_own_listener_is_not_outbound(self):
        self.assertEqual(self.detect([_conn("/bin/sh", "203.0.113.5", 50000, inbound=True, local=80)]), [])

    def test_loopback_inside_the_container_is_ignored(self):
        self.assertEqual(self.detect([_conn("/bin/sh", "127.0.0.1", 9000)]), [])

    def test_by_behaviour_a_private_peer_still_counts(self):
        scan = {"stdio": {4242: {0: "102", 1: "102", 2: "102"}}, "ptmx": set(), "pts": set()}
        out = self.detect([_conn("/usr/bin/python3.12", "10.0.5.9", 4444)], scan)
        self.assertEqual([f["target"].get("rule") for f in out], ["stdio"])

    def test_on_the_host_a_private_peer_still_counts_by_name(self):
        host = _conn("/bin/sh", "10.0.0.5", 4444)
        host.pop("netns")
        host.pop("inbound")
        self.assertEqual(len(self.detect([host])), 1)  # la excepción del healthcheck es solo entre contenedores


if __name__ == "__main__":
    unittest.main()

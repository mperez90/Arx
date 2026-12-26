"""0.1.3 · núcleos: las reglas que copian el saludo de una conexión cifrada entran, copian lo justo y cuentan en ESTE núcleo.

La CI lo corre como root en las mismas máquinas virtuales que test_0112_nucleo_carga_root (kernels.yml): con `@ih` y sin él,
con el cgroup en la clave y sin él, lo que sale del host y lo que reenvía de un contenedor. Todo en espacios de red propios:
la tabla del host no se toca. Y, con un programa de verdad, de quién es una conexión que se mantiene con fuera.
"""
import os

os.environ["ARX_LANG"] = "es"

import socket  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import netcover, remoteaccess, tlswire  # noqa: E402
from test_013_destinos import client, crypto, initial, sni, hello  # noqa: E402
from test_013_escucha_root import _ready, apart, load, said, sh  # noqa: E402

OUT, OUT6 = "192.0.2.2", "2001:db8:1::2"
TABLE = """
add table inet arx
add chain inet arx output { type filter hook output priority 0; }
add chain inet arx forward { type filter hook forward priority 0; }
add set inet arx box_if { type ifname; elements = { "b0" }; }
"""
SERVER = """
import socket, sys, threading
def drain(c):
    while c.recv(1 << 16): pass
def serve(fam, addr):
    s = socket.socket(fam, socket.SOCK_STREAM)
    if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, 443)); s.listen(64)
    def take():
        while True: threading.Thread(target=drain, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=take, daemon=True).start()
print("x", flush=True); sys.stdin.readline()
serve(socket.AF_INET, "0.0.0.0"); serve(socket.AF_INET6, "::")
print("y", flush=True); sys.stdin.read()
"""
BOX = r"""
import socket, sys
print("x", flush=True); sys.stdin.readline()
s = socket.create_connection((sys.argv[1], 443), 10); s.sendall(bytes.fromhex(sys.stdin.readline())); s.sendall((b'\x17\x03\x03\x40\x00' + bytes(16384)) * 20)
print("y", flush=True); sys.stdin.read()
"""


@unittest.skipUnless(_ready(), "root en Linux, con nft e ip")
class TheRulesThatCopy(unittest.TestCase):
    def setUp(self):
        self._clear()
        self.addCleanup(self._clear)

    @staticmethod
    def _clear():
        tlswire._flows.clear()
        tlswire._pending.clear()
        tlswire._odd.clear()
        tlswire._state.update(last=None, boxes=None)

    def _apart(self, code, *args):
        """Un proceso con su propio espacio de red, a la espera de que se le ponga el cable."""
        p = subprocess.Popen(["unshare", "-n", sys.executable, "-c", code, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.kill(), p.wait(), p.stdin.close(), p.stdout.close()))
        p.stdout.readline()
        return p

    def _net(self):
        far, box = self._apart(SERVER), self._apart(BOX, OUT)
        r = sh(f"ip link set lo up; ip link add w0 type veth peer name w1; ip link add b0 type veth peer name b1; "
               f"ip link set w1 netns {far.pid}; ip link set b1 netns {box.pid}; ip link set w0 up; ip link set b0 up; "
               "echo 1 >/proc/sys/net/ipv4/ip_forward; "
               "ip addr add 192.0.2.1/24 dev w0; ip -6 addr add 2001:db8:1::1/64 dev w0 nodad; ip addr add 10.9.0.1/24 dev b0; "
               f"F='nsenter -t {far.pid} -n'; $F ip link set lo up; $F ip link set w1 up; $F ip addr add {OUT}/24 dev w1; "
               f"$F ip -6 addr add {OUT6}/64 dev w1 nodad; $F ip route add 10.9.0.0/24 via 192.0.2.1; "
               f"B='nsenter -t {box.pid} -n'; $B ip link set b1 up; $B ip addr add 10.9.0.2/24 dev b1; $B ip route add default via 10.9.0.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        far.stdin.write("\n")
        far.stdin.flush()
        far.stdout.readline()
        return box

    def _read(self, wire, wait=1.0):
        got, end = [], time.monotonic() + wait
        wire.settimeout(0.3)
        while time.monotonic() < end:
            try:
                got += netcover.packets(wire.recv(1 << 17))
            except (TimeoutError, socket.timeout):
                continue
        for prefix, who, payload in got:
            tlswire.note_packet(prefix, who, payload)
        return got

    def _connect(self, *pieces, addr=OUT, pause=0.15):
        s = socket.create_connection((addr, 443), 10)
        self.addCleanup(s.close)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for x in pieces:
            s.sendall(x)
            time.sleep(pause)
        return s

    def _name(self, s, addr=OUT):
        got = tlswire.name_of(s.getsockname()[1], addr, 443)
        return got and got[0]

    def _copy(self, cgroup_key: bool, ih: bool):
        box = self._net()
        self.assertTrue(load(TABLE))
        text = tlswire.rules_text(netcover._known(), cgroup_key=cgroup_key, ih=ih)
        if not load(text):
            return False
        self.assertEqual(tlswire.rules_text(netcover._known(), cgroup_key=cgroup_key, ih=ih), "")          # y no se repiten
        wire = netcover._subscribe()
        self.addCleanup(wire.close)
        first, data = client("a.example.com"), b"\x17\x03\x03\x40\x00" + bytes(16384)

        s = self._connect(first, data, data)
        got = self._read(wire)
        self.assertEqual([(p, who) for p, who, _d in got], [(tlswire.PREFIX, os.geteuid())])             # un paquete y solo uno
        self.assertEqual(self._name(s), "a.example.com")

        self.assertEqual(self._read(wire, 0.4) + (self._connect(b"GET / HTTP/1.1\r\n\r\n" + bytes(4000), bytes(4000)) and self._read(wire)), [])

        for cut in ((100,), (1,), (3, 200)):
            parts, at = [], 0
            for c in (*cut, len(first)):
                parts.append(first[at:c])
                at = c
            s = self._connect(*parts, data, data)
            got = self._read(wire)
            self.assertEqual(self._name(s), "a.example.com", cut)
            self.assertLessEqual(len(got), len(parts) + 1, cut)

        long = hello(sni(b"b.example.com"), (21, bytes(9000)))                                              # más de lo que se copia
        s = self._connect(b"\x16\x03\x01" + len(long).to_bytes(2, "big") + long)
        self._read(wire)
        tlswire.expire(time.time() + 60)
        self.assertEqual(self._name(s), "b.example.com")

        s = self._connect(first, addr=OUT6)
        self._read(wire)
        self.assertEqual(self._name(s, OUT6), "a.example.com")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(initial((crypto(0, hello(sni(b"q.example.com"))) + bytes(1200))[:1162]), (OUT, 443))
            u.sendto(b"\x40" + bytes(1250), (OUT, 443))
            got = self._read(wire)
            self.assertEqual([p for p, _w, _d in got], [tlswire.PREFIX_QUIC])
            self.assertEqual(self._name(u), "q.example.com")

        s = self._connect(client("up.example.com"))
        self._read(wire)
        tlswire.read_kernel()
        for _ in range(200):
            s.sendall(data)
        time.sleep(0.5)
        sent = {n: b for _w, _c, n, _a, b in tlswire.read_kernel()}
        self.assertGreater(sent.get("up.example.com", 0), 200 * 16000)
        self.assertLess(sent["up.example.com"], 200 * 16389 * 1.2)
        self.assertEqual(self._read(wire, 0.5), [])

        box.stdin.write("\n" + client("box.example.com").hex() + "\n")
        box.stdin.flush()
        box.stdout.readline()
        got = self._read(wire)
        self.assertEqual([(p, who[0]) for p, who, _d in got], [(tlswire.PREFIX_BOX, socket.if_nametoindex("b0"))])
        boxed = [(w[0], n, b > 250000) for w, _c, n, _a, b in tlswire.read_kernel() if isinstance(w, tuple)]
        self.assertEqual(boxed, [("b0", "box.example.com", True)])

        for i in range(60):                                                                               # muchos a la vez: no todos
            self._connect(first, pause=0)
        self.assertLessEqual(len(self._read(wire)), 40)
        return True

    @apart
    def test_with_the_inner_header_and_the_cgroup(self):
        if not self._copy(True, True):                                         # entonces Arx pone las otras
            said("sin @ih, o sin el cgroup en la clave")

    @apart
    def test_with_the_inner_header(self):
        if not self._copy(False, True):
            said("sin @ih")

    @apart
    def test_with_the_cgroup(self):
        if not self._copy(True, False):
            said("sin el cgroup en la clave")

    @apart
    def test_without_any(self):
        self.assertTrue(self._copy(False, False))


@unittest.skipUnless(_ready(), "root en Linux, con nft e ip")
class WhoKeepsIt(unittest.TestCase):
    """Un programa que mantiene una conexión con fuera y entra en la puerta de aquí."""

    def setUp(self):
        remoteaccess.reset()
        self.addCleanup(remoteaccess.reset)

    def test_by_its_shape(self):
        code = ("import socket,sys;a=socket.socket();a.connect(('127.0.0.1',int(sys.argv[1])));b=socket.socket();"
                "b.connect(('127.0.0.1',int(sys.argv[1])));print('x',flush=True);sys.stdin.read()")
        with socket.create_server(("127.0.0.1", 0)) as srv:
            port = srv.getsockname()[1]
            with subprocess.Popen([sys.executable, "-c", code, str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as p:
                try:
                    p.stdout.readline()
                    mine = [e for e in remoteaccess.table(os.getpid(), "tcp") if e["dport"] == port]
                    self.assertEqual(len(mine), 2)
                    out = {**mine[0], "dst": "8.8.8.8", "dport": 443, "proto": "tcp", "box": None}
                    door = {**mine[1], "proto": "tcp", "box": None}
                    with mock.patch.object(remoteaccess, "_here", lambda: [out, door]), \
                            mock.patch.object(remoteaccess, "_doors", lambda: {port}):
                        now, until = time.time(), time.monotonic() + 30
                        for i in range(4):
                            remoteaccess.scan(now + 60 * i)
                            while remoteaccess._state["reading"] and time.monotonic() < until:
                                time.sleep(0.05)       # qué programa es lo lee otro hilo
                    found = [f for f in remoteaccess.findings([]) if f["target"].get("pid") == p.pid]
                    self.assertEqual([f["kind"] for f in found], ["remote_access"], remoteaccess._state)
                finally:
                    p.stdin.close()


if __name__ == "__main__":
    unittest.main()

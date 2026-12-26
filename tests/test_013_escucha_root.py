"""0.1.3 · núcleos: lo que se lee de quién escucha en la red contesta igual en ESTE núcleo.

La CI lo corre como root en las mismas máquinas virtuales que test_0112_nucleo_carga_root (kernels.yml):
  · el filtro de un socket de paquetes, por el volcado del núcleo y preguntado al socket de otro proceso;
  · las reglas que cuentan lo que llega a un puerto UDP y lo que sale de él, en el host y en un contenedor, con el
    cgroup en la clave si el núcleo lo admite, y la que apunta las llamadas del testigo: entran, cuentan y se leen.
Las reglas se ponen en un espacio de red propio, con su veth: la tabla del host no se toca.
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import ipaddress  # noqa: E402
import platform  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import natmap, nftnl, rawsock, udpwatch  # noqa: E402

CLONE_NEWNET = 0x40000000
ARP = [(0x28, 0, 0, 12), (0x15, 0, 1, 0x0806), (0x06, 0, 0, 0xFFFF), (0x06, 0, 0, 0)]
ECHO = [(0x30, 0, 0, 20), (0x15, 0, 1, 0), (0x06, 0, 0, 0xFFFF), (0x06, 0, 0, 0)]
HOLDS = """
import ctypes, socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 1)
code = bytes.fromhex(sys.argv[1]); keep = ctypes.create_string_buffer(code, len(code))
s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HxxxxxxQ", len(code) // 8, ctypes.addressof(keep)))
print(__import__("os").fstat(s.fileno()).st_ino, flush=True); sys.stdin.read()
"""


def _ready() -> bool:
    return sys.platform.startswith("linux") and os.geteuid() == 0 and bool(shutil.which("nft") and shutil.which("ip"))


def said(text: str) -> None:
    print(f"núcleo {platform.release()}: {text}", file=sys.stderr, flush=True)


def code_of(insns) -> bytes:
    return b"".join(struct.pack("=HBBI", *i) for i in insns)


def attach(sock, insns) -> None:
    code = code_of(insns)
    keep = ctypes.create_string_buffer(code, len(code))
    sock.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HxxxxxxQ", len(insns), ctypes.addressof(keep)))


def sh(text: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", "-ec", text], input=stdin, capture_output=True, text=True, timeout=60)


def load(text: str) -> bool:
    r = sh("nft -f -", text)
    if r.returncode:
        said(r.stderr.strip()[:300])
    return r.returncode == 0


def apart(fn):
    """La prueba, en un hilo con su espacio de red: lo que lanza lo hereda."""
    def run(self):
        got = []

        def worker():
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.unshare(CLONE_NEWNET):
                    raise OSError(ctypes.get_errno(), "unshare")
                fn(self)
            except BaseException as e:  # noqa: BLE001 - se cuenta en el hilo de la prueba
                got.append(e)
        t = threading.Thread(target=worker)
        t.start()
        t.join(120)
        if t.is_alive():
            self.fail("no acabó")
        if got:
            raise got[0]
    run.__name__, run.__doc__ = fn.__name__, fn.__doc__
    return run


def summed(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    n = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def frame(mac: bytes, src: str, dst: str, proto: int, sport: int = 0, dport: int = 0) -> bytes:
    """Una trama con un paquete UDP, la primera de una conexión TCP o un ping."""
    a, b = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if proto == 17:
        body, at = struct.pack("!HHHH", sport, dport, 12, 0) + b"hola", 6
    elif proto == 6:
        body, at = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 2, 1024, 0, 0), 16
    else:
        body, at = struct.pack("!BBHHH", 8 if a.version == 4 else 128, 0, 0, 7, 1) + b"hola", 2
    fake = b"" if proto == 1 else a.packed + b.packed + struct.pack("!II", len(body), proto)
    body = body[:at] + struct.pack("!H", summed(fake + body)) + body[at + 2:]
    if a.version == 4:
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0, a.packed, b.packed)
        head = head[:10] + struct.pack("!H", summed(head)) + head[12:]
    else:
        head = struct.pack("!IHBB", 6 << 28, len(body), proto, 64) + a.packed + b.packed
    return mac + b"\x02\0\0\0\0\x09" + struct.pack("!H", 0x0800 if a.version == 4 else 0x86DD) + head + body


@unittest.skipUnless(_ready(), "root en Linux, con nft e ip")
class TheFilterOfASocket(unittest.TestCase):
    def test_from_the_dump(self):
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as s:
            attach(s, ARP)
            got = rawsock.packet_filters().get(os.fstat(s.fileno()).st_ino)
            self.assertIsNotNone(got)
            self.assertEqual([tuple(i) for i in got["filter"]], ARP)
            attach(s, ECHO)                                                    # el mismo socket, con otro
            got = rawsock.packet_filters()[os.fstat(s.fileno()).st_ino]
            self.assertEqual([tuple(i) for i in got["filter"]], ECHO)

    def test_asked_to_the_socket_of_another_process(self):
        with subprocess.Popen([sys.executable, "-c", HOLDS, code_of(ECHO).hex()], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as p:
            try:
                inode = int(p.stdout.readline())
                got = rawsock._own_filter(p.pid, inode)
                self.assertIsNotNone(got)
                self.assertEqual([tuple(i) for i in got["filter"]], ECHO)
                self.assertEqual(got["family"], socket.AF_INET)
            finally:
                p.stdin.close()


@unittest.skipUnless(_ready(), "root en Linux, con nft e ip")
class TheRulesThatCount(unittest.TestCase):
    def setUp(self):
        udpwatch.reset()
        self.addCleanup(udpwatch.reset)

    def _net(self):
        """Un cable entre esta red y ella misma: lo que se manda por `w0` llega por `w1`, y `d0` es a donde se reenvía."""
        r = sh("ip link set lo up; ip link add w0 type veth peer name w1; ip link add d0 type dummy; "
               "echo 1 >/proc/sys/net/ipv4/ip_forward; echo 1 >/proc/sys/net/ipv6/conf/all/forwarding; "
               "for i in all w1; do echo 0 >/proc/sys/net/ipv4/conf/$i/rp_filter; done; "
               "ip link set w1 address 02:00:00:00:00:01; for i in w0 w1 d0; do ip link set $i up; done; "
               "ip addr add 192.0.2.1/24 dev w1; ip addr add 198.51.100.1/24 dev d0; "
               "ip -6 addr add 2001:db8:1::1/64 dev w1 nodad; ip -6 addr add 2001:db8:2::1/64 dev d0 nodad")
        self.assertEqual(r.returncode, 0, r.stderr)
        wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        self.addCleanup(wire.close)
        wire.bind(("w0", 0))
        return lambda *a, **kw: wire.send(frame(b"\x02\0\0\0\0\x01", *a, **kw))

    def _count(self, cgroup_key: bool):
        send = self._net()
        boxes = {("198.51.100.7", 5300), ("2001:db8:2::7", 5300), ("198.51.100.7", None), ("2001:db8:2::7", None)}
        self.assertIs(nftnl.has_set(udpwatch.MUTE_IN), False)
        if not load(udpwatch.mute_text({5300}, True, cgroup_key, boxes)):
            return None
        self.assertIs(nftnl.has_set(udpwatch.MUTE_IN), True)
        udpwatch._mute["have"] = (frozenset({5300}), True, frozenset(boxes))
        self.assertEqual(udpwatch._mute_read(), {})
        for _ in range(3):
            send("192.0.2.9", "192.0.2.1", 17, 4000, 5300)
            send("192.0.2.9", "198.51.100.7", 17, 4000, 5300)
            send("2001:db8:1::9", "2001:db8:2::7", 17, 4000, 5300)
            send("192.0.2.9", "198.51.100.7", 1)
            send("2001:db8:1::9", "2001:db8:2::7", 58)
        send("192.0.2.9", "192.0.2.1", 17, 4000, 5301)                         # otro puerto: no es lo que se cuenta
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("0.0.0.0", 5300))
            s.sendto(b"hola", ("198.51.100.9", 9))
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, 1) as s:
            s.sendto(struct.pack("!BBHHH", 8, 0, 0xF7FF, 0, 0), ("198.51.100.9", 0))
        got = udpwatch._mute_read()
        asked = [k for k in got if k[0] == udpwatch.MUTE_PING]
        self.assertEqual([k[1] for k in asked], [0])
        self.assertEqual({k: n for k, n in got.items() if k not in asked},
                         {(udpwatch.MUTE_IN, 5300): 3, (udpwatch.MUTE_OUT, 5300): 1,
                          ("udpmute_i4", "198.51.100.7", 5300): 3, ("udpmute_i6", "2001:db8:2::7", 5300): 3,
                          ("udpmute_i4p", "198.51.100.7", None): 3, ("udpmute_i6p", "2001:db8:2::7", None): 3})
        self.assertTrue(load(udpwatch.mute_text((), False, cgroup_key)))       # y se quitan enteras
        self.assertNotIn("udpmute", sh("nft list ruleset").stdout)
        return asked[0]

    @apart
    def test_with_the_cgroup(self):
        got = self._count(True)
        if got is None:                                                        # entonces Arx pone las otras
            said("sin el cgroup en la clave")
            return
        with open("/proc/self/cgroup", encoding="utf-8") as f:
            path = next(ln for ln in f.read().split("\n") if ln.startswith("0::"))[4:]
        want = udpwatch._level2(path)
        said(f"cgroup de la clave {got[2]}, el de {path!r} {want}")
        if want is not None:
            self.assertEqual(got[2], want)

    @apart
    def test_without_it(self):
        self.assertIsNotNone(self._count(False))

    @apart
    def test_the_calls_of_a_witness(self):
        send = self._net()
        self.assertTrue(load(natmap.rules_text([ipaddress.ip_address("192.0.2.9"), ipaddress.ip_address("2001:db8:1::9")])))
        self.assertIs(nftnl.has_set(natmap.SEEN), True)
        send("192.0.2.9", "192.0.2.1", 6, 40001, 22)
        send("2001:db8:1::9", "2001:db8:1::1", 6, 40002, 443)
        send("192.0.2.8", "192.0.2.1", 6, 40003, 25)                           # no es el testigo
        self.assertEqual(natmap._arrived(), {40001: {22}, 40002: {443}})
        self.assertTrue(load(natmap.rules_text(())))
        self.assertIs(nftnl.has_set(natmap.SEEN), False)


if __name__ == "__main__":
    unittest.main()

"""Arx 0.1.3 · remoteaccess: los programas que dejan entrar en el servidor desde fuera sin abrir un puerto.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.modules import (attack, baseline, boxnet, dnstunnel, flowwatch, rawsock, remoteaccess, tlswire)  # noqa: E402
from test_013_rawsock import NOW, owned  # noqa: E402

OUT, HERE = "104.18.0.7", "192.0.2.10"
HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def row(src: str, sport: int, dst: str, dport: int, state: int, uid: int, inode: int) -> str:
    return f"   0: {src}:{sport:04X} {dst}:{dport:04X} {state:02X} 00000000:00000000 00:00000000 00000000 {uid:5} 0 {inode} 1 0 20 4 30 10 -1\n"


def sock(inode: int, dst: str = OUT, dport: int = 443, sport: int = 40000, uid: int = 0, box=None, proto: str = "tcp") -> dict:
    return {"src": HERE, "sport": sport, "dst": dst, "dport": dport, "uid": uid, "inode": inode, "proto": proto, "box": box}


class Known(unittest.TestCase):
    def test_who_answers_at_that_name(self):
        for host, key in (("region1.v2.argotunnel.com", "cloudflared"), ("ARGOTUNNEL.com.", "cloudflared"), ("connect.eu.ngrok.com", "ngrok"),
                          ("global.rel.tunnels.api.visualstudio.com", "vscode-tunnel"), ("relay-0a.net.anydesk.com", "anydesk"),
                          ("rs-ny.rustdesk.com", "rustdesk"), ("router15.teamviewer.com", "teamviewer"), ("derp3.tailscale.com", "tailscale"),
                          ("nyc1.tmate.io", "tmate")):
            self.assertEqual(remoteaccess.tool_of(host), key, host)
        for host in ("", None, "www.cloudflare.com", "ngrok.com", "www.ngrok.com", "pkgs.tailscale.com", "notargotunnel.com", "github.com",
                     "www.teamviewer.com", "argotunnel.com.example"):
            self.assertIsNone(remoteaccess.tool_of(host), host)

    def test_each_one_can_be_told_by_something(self):
        for key, tool in remoteaccess.TOOLS.items():
            self.assertTrue(tool.names or tool.hosts, key)
            self.assertTrue(tool.go or tool.dep or tool.marks or tool.hosts, key)
            for group in tool.marks:
                self.assertTrue(all(len(m) >= 6 for m in group), key)


class Contents(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile()
        self.addCleanup(self.f.close)

    def of(self, data: bytes):
        self.f.seek(0)
        self.f.truncate()
        self.f.write(data)
        self.f.flush()
        return remoteaccess.contents(self.f.fileno())

    @staticmethod
    def go(path: str, *deps) -> bytes:
        lines = [f"path\t{path}", f"mod\t{path}\t(devel)\t", *(f"dep\t{d}\tv1.0.0\th1:x=" for d in deps)]
        return remoteaccess.GO_START + "\n".join(lines).encode() + b"\n" + bytes(16)

    def test_by_its_go_modules(self):
        elf = b"\x7fELF" + bytes(2000)
        self.assertEqual(self.of(elf + self.go("github.com/cloudflare/cloudflared/cmd/cloudflared")), "cloudflared")      # así es el de su paquete
        self.assertEqual(self.of(elf + self.go("tailscale.com/cmd/tailscaled")), "tailscale")
        self.assertIsNone(self.of(elf + self.go("tailscale.com/cmd/tailscale")))                                          # solo manda órdenes
        self.assertEqual(self.of(elf + self.go("command-line-arguments", "golang.org/x/net", "github.com/jpillora/chisel")), "chisel")
        self.assertIsNone(self.of(elf + self.go("example.com/web", "golang.org/x/net")))
        self.assertIsNone(self.of(self.go("github.com/jpillora/chisel")))        # no es un programa

    def test_at_the_edge_of_what_is_read_each_time(self):
        mod = self.go("github.com/jpillora/chisel")
        for back in (1, 8, 16, 20, 21, 40):
            self.assertEqual(self.of(b"\x7fELF" + bytes(remoteaccess.CHUNK - 4 - back) + mod), "chisel", back)
        mark = remoteaccess.TOOLS["bore"].marks[0][0]
        for back in range(1, len(mark) + 1):
            self.assertEqual(self.of(b"\x7fELF" + bytes(remoteaccess.CHUNK - 4 - back) + mark), "bore", back)

    def test_all_the_marks_of_a_group(self):
        one, two = remoteaccess.TOOLS["tmate"].marks[0]
        self.assertIsNone(self.of(b"\x7fELF" + one))
        self.assertEqual(self.of(b"\x7fELF" + one + bytes(2 << 20) + two), "tmate")

    def test_what_is_not_well_written(self):
        for tail in (b"", b"path\t", b"path\t\xff\xfe\n", b"path", b"dep\n\t\t\n" * 9000):
            self.assertIsNone(self.of(b"\x7fELF" + bytes(50) + remoteaccess.GO_START + tail))
        self.assertIsNone(self.of(b""))


class Table(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        os.makedirs(f"{self.proc}/9/net")

    def put(self, name, text):
        with open(f"{self.proc}/9/net/{name}", "w", encoding="utf-8", newline="\n") as f:
            f.write(HEAD + text)

    def test_what_this_side_opened(self):
        if sys.byteorder != "little":
            self.skipTest("las direcciones de este ejemplo van en little endian")
        self.put("tcp", row("00000000", 8080, "00000000", 0, 10, 0, 1) + row("0A0200C0", 8080, "07C01268", 5000, 1, 0, 2)
                 + row("0A0200C0", 40000, "07001268", 443, 1, 33, 3) + row("0A0200C0", 40001, "07001268", 443, 6, 0, 0) + "   1: zz\n   2: 0A02")
        self.put("tcp6", row("0000000000000000FFFF00000100007F", 40002, "0000000000000000FFFF00000100007F", 22, 1, 0, 4))
        got = remoteaccess.table(9, "tcp", self.proc)
        self.assertEqual([(e["inode"], e["dst"], e["dport"], e["uid"]) for e in got], [(3, "104.18.0.7", 443, 33), (4, "127.0.0.1", 22, 0)])
        self.assertEqual(remoteaccess.table(10, "tcp", self.proc), [])
        self.assertEqual(remoteaccess.table(9, "udp", self.proc), [])


class Scan(unittest.TestCase):
    """Dos pasadas con lo que habría en el sistema."""

    def setUp(self):
        remoteaccess.reset()
        self.addCleanup(remoteaccess.reset)
        self.here, self.owner, self.of, self.tool, self.names, self.serving = [], {}, {}, {}, {}, False
        self.shipped: dict = {}
        self.kept: list = []
        patches = [(os, "geteuid", lambda: 0), (remoteaccess, "_here", lambda: self.here), (remoteaccess, "_doors", lambda: {22, 3389}),
                   (flowwatch, "_owner_pids", lambda inodes, proc="/proc": {i: self.owner[i] for i in inodes if i in self.owner}),
                   (rawsock, "_owner", lambda pid, proc="/proc": self.of.get(pid)), (rawsock, "_gone", lambda o: False),
                   (rawsock, "_as_shipped", lambda o: self.shipped.get(o["pid"], True)),
                   (remoteaccess, "_program", lambda o, budget: self.tool.get(o["pid"])), (remoteaccess, "_shell_inside", lambda pid: False),
                   (remoteaccess, "_serves", lambda pid: self.serving), (tlswire, "name_of", lambda *a, **k: None),
                   (dnstunnel, "names_of", lambda ip, now=None: self.names.get(ip, [])), (tlswire, "_watchers", []),
                   (remoteaccess, "_main", lambda o: "cloudflared" in o["who"]), (os.path, "lexists", lambda p: True),
                   (remoteaccess, "_account", lambda uid: {33: "www-data", 1000: "ana"}.get(uid, "root")),
                   (remoteaccess, "_of_a_service", lambda uid: uid == 33),
                   (baseline, "adopt_items", lambda name, items: self.kept.extend(items)),
                   (baseline, "update_items", lambda name, items: self.kept.extend(items))]
        for target, name, new in patches:
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def program(self, pid, who, exe, inode, tool=None, uid=0, **kw):
        self.of[pid] = {**owned(who, pid), "exe": exe, "uid": uid}
        self.owner[inode] = pid
        self.tool[pid] = tool
        self.here.append(sock(inode, uid=uid, **kw))

    def passes(self, n=2):
        for i in range(n):
            remoteaccess.scan(NOW + 60 * i)

    def test_the_one_of_a_package_is_said_once(self):
        self.program(10, "unit:cloudflared.service", "/usr/bin/cloudflared", 1, "cloudflared")
        self.passes(1)
        self.assertEqual(remoteaccess.findings([]), [])                    # una sola pasada no dice lo que dura
        self.passes(1)
        found = remoteaccess.findings([])
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("remote_access", "info")])
        self.assertIn("Cloudflare Tunnel", found[0]["detail"])
        self.assertEqual(self.kept, [found[0]["item"]])
        self.assertEqual(remoteaccess.findings(self.kept), [])

    def test_while_learning_it_is_normal(self):
        self.program(10, "unit:cloudflared.service", "/usr/bin/cloudflared", 1, "cloudflared")
        self.passes()
        self.assertEqual(remoteaccess.findings([], learning=True), [])
        self.assertEqual(remoteaccess.findings(None), [])
        self.assertEqual(self.kept, ["unit:cloudflared.service cloudflared"] * 2)

    def test_the_one_put_by_hand(self):
        self.program(10, "unit:cloudflared.service", "/usr/local/bin/cloudflared", 1, "cloudflared")
        self.shipped[10] = False
        self.passes()
        found = remoteaccess.findings([])
        self.assertEqual([f["sev"] for f in found], ["med"])
        self.assertEqual(self.kept, [])

    def test_from_where_nobody_installs(self):
        """También mientras se aprende: ni la carpeta temporal, ni la cuenta de un servicio, ni otro nombre son una instalación."""
        self.program(10, "unit:web.service", "/tmp/x/agent", 1, "chisel", uid=33)
        self.program(11, "unit:web.service", "/usr/bin/cloudflared", 2, "cloudflared", uid=33)
        self.program(12, "uid:ana", "/home/ana/bin/updater", 3, "frp", uid=1000)
        self.program(13, "image:app", "/usr/bin/ngrok", 4, "ngrok", box=13)
        self.shipped.update({10: False, 12: False})
        self.passes()
        found = {f["target"]["pid"]: f for f in remoteaccess.findings([], learning=True)}
        self.assertEqual({p: f["sev"] for p, f in found.items()}, {10: "high", 11: "high", 12: "high", 13: "high"})
        for pid, reason in ((10, "place"), (11, "service"), (12, "name"), (13, "box")):
            self.assertIn(remoteaccess.tr(remoteaccess.WHY[reason]), found[pid]["detail"], pid)
        self.assertEqual(self.kept, [])

    def test_by_whom_it_calls(self):
        self.program(10, "uid:ana", "/home/ana/a.bin", 1, uid=1000)
        self.names[OUT] = ["region1.v2.argotunnel.com"]
        self.shipped[10] = False
        self.passes()
        found = remoteaccess.findings([])
        self.assertEqual([(f["sev"], f["target"]["tool"]) for f in found], [("med", "cloudflared")])

    def test_by_its_shape(self):
        """Mantiene una conexión con fuera y a la vez entra en la puerta de este servidor."""
        self.program(10, "uid:ana", "/home/ana/a.bin", 1, uid=1000)
        self.here.append(sock(2, "127.0.0.1", 22, 41000))
        self.owner[2] = 10
        self.shipped[10] = False
        self.passes()
        found = remoteaccess.findings([])
        self.assertEqual([(f["sev"], f["target"]["tool"]) for f in found], [("med", remoteaccess.UNKNOWN)])

    def test_the_shape_of_what_receives_visits(self):
        """Un proxy de un paquete, que recibe, también habla con los dos lados."""
        self.program(10, "unit:haproxy.service", "/usr/sbin/haproxy", 1)
        self.here.append(sock(2, "127.0.0.1", 22, 41000))
        self.owner[2], self.serving = 10, True
        self.passes(4)
        self.assertEqual(remoteaccess.findings([]), [])

    def test_the_rest_of_what_talks_with_outside(self):
        self.program(10, "unit:app.service", "/usr/bin/node", 1)
        self.program(11, "uid:ana", "/usr/bin/ssh", 2, uid=1000, dport=22)
        self.passes(3)
        self.assertEqual(remoteaccess.findings([]), [])

    def test_a_call_of_one_that_is_normal_here(self):
        """Llamó y cerró al arrancar o al parar: si ese servicio ya es normal aquí, no es nuevo."""
        hit = {"who": 0, "box": False, "src": HERE, "sport": 40100, "dst": OUT, "dport": 443, "quic": False, "at": NOW, "said": "",
               "name": "nyc1.tmate.io"}
        remoteaccess._watch(hit)
        self.passes()
        self.assertEqual([f["sev"] for f in remoteaccess.findings([])], ["med"])
        self.assertEqual([f["sev"] for f in remoteaccess.findings(["unit:x.service chisel"])], ["med"])
        self.assertEqual(remoteaccess.findings(["unit:x.service tmate"]), [])

    def test_one_that_already_hung_up(self):
        hit = {"who": 33, "box": False, "src": HERE, "sport": 40100, "dst": OUT, "dport": 443, "quic": False, "at": NOW, "said": "",
               "name": "nyc1.tmate.io"}
        remoteaccess._watch(hit)
        remoteaccess._watch({**hit, "name": "www.python.org"})
        self.assertEqual(len(remoteaccess._hits), 1)
        with mock.patch.object(boxnet, "who", lambda *a: ("image:app", "app")):
            remoteaccess._watch({**hit, "who": ("veth1", "02:42:ac:11:00:02"), "box": True})
            self.passes()
        found = remoteaccess.findings([])
        self.assertEqual({(f["target"]["principal"], f["sev"]) for f in found}, {("uid:www-data", "high"), ("image:app", "med")})

    def test_nothing_without_root(self):
        self.program(10, "unit:web.service", "/tmp/x/agent", 1, "chisel")
        with mock.patch.object(os, "geteuid", lambda: 1000):
            self.passes()
        self.assertEqual(remoteaccess.findings([]), [])


class Program(unittest.TestCase):
    def test_read_once(self):
        from arx.modules import fusefence, statsig
        remoteaccess.reset()
        self.addCleanup(remoteaccess.reset)
        reads = []
        f = tempfile.NamedTemporaryFile()
        self.addCleanup(f.close)
        with mock.patch.object(fusefence, "stat_proc_exe", lambda pid: os.stat(f.name)), \
                mock.patch.object(fusefence, "safe_open", lambda path: os.open(f.name, os.O_RDONLY)), \
                mock.patch.object(rawsock, "_as_shipped", lambda o: False), mock.patch.object(statsig, "sig", lambda st: (st.st_dev, st.st_ino)), \
                mock.patch.object(remoteaccess, "contents", lambda fd: reads.append(fd) or "frp"):
            self.assertIsNone(remoteaccess._program({"pid": 1, "exe": "/opt/a"}, [0]))      # queda para la siguiente
            budget = [3]
            for _ in range(3):
                self.assertEqual(remoteaccess._program({"pid": 1, "exe": "/opt/a"}, budget), "frp")
        self.assertEqual((len(reads), budget), (1, [2]))

    def test_the_one_of_a_package_is_not_read(self):
        from arx.modules import fusefence
        remoteaccess.reset()
        with mock.patch.object(fusefence, "stat_proc_exe", lambda pid: os.stat(__file__)), \
                mock.patch.object(rawsock, "_as_shipped", lambda o: True), mock.patch.object(remoteaccess, "contents", side_effect=AssertionError):
            self.assertEqual(remoteaccess._program({"pid": 1, "exe": "/usr/sbin/tailscaled"}, [3]), "tailscale")
            self.assertIsNone(remoteaccess._program({"pid": 1, "exe": "/usr/bin/nginx"}, [3]))


class Registered(unittest.TestCase):
    def test_where_it_is_listed(self):
        self.assertEqual(attack.technique_ids("remote_access"), ["T1219", "T1572"])
        self.assertIn(remoteaccess.SET, baseline.GROUPED_SETS)
        for text in remoteaccess.WHY.values():
            self.assertNotEqual(remoteaccess.tr(text), text)


if __name__ == "__main__":
    unittest.main()

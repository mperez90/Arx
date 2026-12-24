"""Arx 0.1.3 · rawsock: qué servicio o contenedor tiene un socket de paquete o crudo.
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

from arx.modules import attack, baseline, egressbook, flowwatch, netcover, rawsock  # noqa: E402

NOW, DAY = 1_790_000_000.0, 86400
PACKET = "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n"
RAW = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"


def raw(inode: int, proto: int, addr: str = "00000000") -> str:
    return f"  {proto}: {addr}:{proto:04X} {addr}:0000 07 00000000:00000000 00:00000000 00000000     0        0 {inode} 2 0000000000000000 0\n"


def packet(inode: int, proto: str = "0800") -> str:
    return f"0000000000000000 3      3    {proto}   2     1 0      0      {inode}\n"


class Case(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        rawsock.reset()
        self.addCleanup(rawsock.reset)

    def put(self, pid, **files):
        os.makedirs(f"{self.proc}/{pid}/net", exist_ok=True)
        for name, text in files.items():
            with open(f"{self.proc}/{pid}/" + (f"net/{name}" if name in rawsock.FILES else name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)


class Table(Case):
    def test_what_the_kernel_lists(self):
        self.put("self", packet=PACKET + packet(501) + packet(502, "88cc"), raw=RAW + raw(601, 112) + raw(602, 1) + raw(603, 255),
                 raw6=RAW + raw(701, 58, "0" * 32) + raw(702, 6, "0" * 32))
        self.assertEqual(rawsock.table("self", self.proc), {501: "packet", 502: "packet", 601: "raw 112", 603: "raw 255", 702: "raw 6"})

    def test_what_is_missing_or_not_understood(self):
        self.assertEqual(rawsock.table(77, self.proc), {})
        self.put("self", packet=PACKET + "a b\n" + packet(501), raw=RAW + "x y z\n" + "1: aa:zz\n")
        self.assertEqual(rawsock.table("self", self.proc), {501: "packet"})

    def test_whose_it_is(self):
        self.put(10, cgroup="0::/system.slice/web.service\n", comm="python3\n")
        with mock.patch.object(netcover, "image_of", lambda what: None):
            got = rawsock._owner(10, self.proc)
        self.assertEqual((got[0], got[2], got[3]), ("unit:web.service", "python3", 10))
        self.assertIsNone(rawsock._owner(11, self.proc))


class Scan(Case):
    def test_only_what_was_not_there_is_looked_for(self):
        tables, asked = {"self": {1: "packet"}, 90: {2: "raw 6"}}, []
        owner = {1: 10, 2: 20, 3: 30}
        with mock.patch.object(rawsock, "table", lambda pid="self", proc="/proc": dict(tables.get(pid, {}))), \
                mock.patch.object(flowwatch, "spaces", lambda within=90.0: {"net:[1]": 90}), \
                mock.patch.object(flowwatch, "_owner_pids", lambda inodes: asked.append(set(inodes)) or {i: owner[i] for i in inodes if i in owner}), \
                mock.patch.object(rawsock, "_owner", lambda pid, proc="/proc": (f"unit:s{pid}.service", f"s{pid}", "x", pid)):
            rawsock.scan()
            rawsock.scan()
            self.assertEqual((asked, rawsock._state["now"]), ([{1, 2}], {1: "packet", 2: "raw 6"}))
            tables["self"] = {3: "packet", 4: "packet"}
            rawsock.scan()
            rawsock.scan()
            self.assertEqual(asked, [{1, 2}, {3, 4}])                       # el 4 no era de nadie: no se vuelve a buscar
            self.assertEqual({i: o and o[0] for i, o in rawsock._state["of"].items()}, {2: "unit:s20.service", 3: "unit:s30.service", 4: None})
            with mock.patch.object(rawsock, "KNOWN_MAX", 3):
                tables["self"] = {3: "packet", 5: "packet", 6: "packet"}
                owner[5] = 50
                rawsock.scan()
            self.assertEqual(len(rawsock._state["of"]), 3)


class Told(Case):
    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {f"ARX_{x}_DIR": os.path.join(self.proc, x.lower()) for x in ("STATE", "CONFIG", "RUN")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"])
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        egressbook.part("since")["rawsock"] = {"at": NOW - 30 * DAY}
        self.learned, self.adopted = [], []
        for name, some in (("update_items", self.learned), ("adopt_items", self.adopted)):
            q = mock.patch.object(baseline, name, lambda key, items, some=some: some.append((key, sorted(items))))
            q.start()
            self.addCleanup(q.stop)

    def there(self, *socks):
        rawsock._state.update(now={i: k for i, (_w, k) in enumerate(socks)},
                              of={i: w and (w, f"servicio {w[5:]}", "python3", 10) for i, (w, _k) in enumerate(socks)})

    def test_a_service_that_had_none(self):
        self.there(("unit:web.service", "packet"), ("unit:web.service", "raw 6"), ("unit:db.service", "packet"))
        (f,) = rawsock.findings(["unit:db.service packet"], now=NOW)
        self.assertEqual((f["sev"], f["kind"], f["set"], f["item"]),
                         ("med", "raw_socket", "raw_sockets", "unit:web.service packet + unit:web.service raw 6"))
        self.assertIn("servicio web.service tiene un socket que escribe sus propios paquetes (packet, raw 6), abierto por python3", f["detail"])
        self.assertEqual(rawsock.findings(["unit:db.service packet", "unit:web.service packet", "unit:web.service raw 6"], now=NOW), [])
        self.assertEqual((self.learned, self.adopted), ([], []))
        self.assertIn("raw_sockets", baseline.GROUPED_SETS)
        self.assertEqual(attack.technique_ids("raw_socket"), ["T1040", "T1095"])

    def test_a_container_and_a_job_too(self):
        self.there(("image:web", "packet"), ("cron:ana", "raw 6"), ("pod:x/y", "packet"))
        self.assertEqual([f["target"]["principal"] for f in rawsock.findings([], now=NOW)], ["cron:ana", "image:web", "pod:x/y"])

    def test_neither_who_carries_the_network_nor_a_session(self):
        self.there(("unit:systemd-networkd.service", "packet"), ("unit:ifup@eth0.service", "packet"), ("unit:keepalived.service", "raw 112"),
                   ("session:ana", "packet"), ("uid:root", "packet"), (None, "packet"))
        self.assertEqual(rawsock.findings([], now=NOW), [])

    def test_what_is_there_at_first_or_while_learning_is_usual(self):
        self.assertEqual(rawsock.findings(None, now=NOW), [])                    # aún no se miró
        self.assertEqual(self.adopted, [])
        rawsock._state.update(now={})
        self.assertEqual(rawsock.findings(None, now=NOW), [])
        self.assertEqual(self.adopted, [("raw_sockets", [])])                     # y desde ahora, lo que aparezca es nuevo
        self.there(("unit:web.service", "packet"))
        self.assertEqual(rawsock.findings(None, now=NOW), [])
        self.assertEqual(self.adopted[1:], [("raw_sockets", ["unit:web.service packet"])])
        self.assertEqual(rawsock.findings([], learning=True, now=NOW), [])
        egressbook.part("since")["rawsock"] = {"at": NOW - 6 * DAY}
        self.assertEqual(rawsock.findings([], now=NOW), [])
        self.assertEqual(self.learned, [("raw_sockets", ["unit:web.service packet"])] * 2)
        self.assertEqual(len(rawsock.findings([], now=NOW + 2 * DAY)), 1)


if __name__ == "__main__":
    unittest.main()

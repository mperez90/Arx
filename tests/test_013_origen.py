"""0.1.3 · quién escucha, quién cambió un fichero y qué ejecutó lo que dura muy poco: lo que se hace con lo que cuenta el
núcleo. Con el núcleo de verdad, test_013_origen_root."""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")]

from arx.modules import (authorwatch, bindtrace, bpfring, doctor, execwatch, explain, flowwatch, integrity,  # noqa: E402
                         origin, portwatch, sensors)
from arx.modules.response import nft, policy  # noqa: E402

TICK = origin._TICK_NS
SEC = 10**9


def patch(case, target, name, value):
    p = mock.patch.object(target, name, value)
    case.addCleanup(p.stop)
    return p.start()


def an_exec(pid=100, start=50, path="/usr/bin/true", argv=("true",), ppid=10, pstart=5, ktime=None, uid=0, auid=1000, ses=3,
            cut=False, script=False, inode=7, cg2=1):
    args = b"".join(a.encode() + b"\0" for a in argv)
    ktime = time.monotonic_ns() if ktime is None else ktime
    head = struct.pack("<IIQQQQQIIQII", bpfring.KIND_EXEC, len(args) + (5000 if cut else 0), ktime, start * TICK, pid << 32 | pid,
                       uid, cg2, ppid, auid, pstart * TICK, ses, int(script))
    return (head + os.path.basename(path)[:15].encode().ljust(16, b"\0") + struct.pack("<Q", inode)
            + path.encode().ljust(origin.PATH, b"\0") + args)


def a_listen(state=origin.TCP_LISTEN, pid=100, inode=900, port=4444, ktime=SEC, start=50, uid=33, netns=1, cg2=1):
    raw = struct.pack("<IIQQQQQQII", bpfring.KIND_LISTEN, state, ktime, pid << 32 | pid, uid, cg2, inode, start * TICK, 2, port)
    return raw + b"nc".ljust(16, b"\0") + bytes([192, 0, 2, 1]).ljust(16, b"\0") + struct.pack("<Q", netns)


class FakeRing:
    def __init__(self):
        self.raws, self.lost_n = [], 0

    def drain(self):
        got, self.raws = self.raws, []
        return got

    def lost(self):
        return self.lost_n

    def close(self):
        pass


class WithOrigin(unittest.TestCase):
    """El anillo, de mentira; lo demás, lo del producto."""

    def setUp(self):
        self.addCleanup(origin.stop)
        self.addCleanup(bindtrace.LISTENS.clear)
        origin.stop()
        bindtrace.LISTENS.clear()
        self.ring = FakeRing()
        origin._state.update(ring=self.ring, netns=1, started=True)
        origin._state["fds"].update(exec=[], listen=[])
        origin._state["why"].update(exec=None, listen=None, fork="no", files="no")
        execwatch._judged.clear()

    def put(self, *raws):
        self.ring.raws += raws
        return origin.pump()


class TheBook(WithOrigin):
    def test_what_is_read_of_an_exec(self):
        self.put(an_exec(argv=("true", "a b", ""), script=True))
        e = origin.execs_of(100)[0]
        self.assertEqual((e["pid"], e["start"], e["ppid"], e["parent_start"], e["uid"], e["auid"], e["ses"]),
                         (100, 50, 10, 5, 0, 1000, 3))
        self.assertEqual((e["path"], e["argv"], e["cut"], e["script"], e["inode"], e["comm"]),
                         ("/usr/bin/true", ["true", "a b", ""], False, True, 7, "true"))
        self.assertEqual(origin.execs_of(100, 51), [])
        self.put(an_exec(pid=101, cut=True, auid=0xFFFFFFFF))
        e = origin.execs_of(101)[0]
        self.assertTrue(e["cut"])
        self.assertIsNone(e["auid"])

    def test_the_book_has_a_limit(self):
        self.put(*[an_exec(path=f"/bin/p{i}") for i in range(origin.PER_PID + 2)])
        self.assertEqual([e["path"] for e in origin.execs_of(100)], [f"/bin/p{i}" for i in range(2, origin.PER_PID + 2)])
        with mock.patch.object(origin, "EXECS_MAX", 3):
            self.put(*[an_exec(pid=200 + i) for i in range(5)])
        self.assertEqual((origin.execs_of(100), origin.execs_of(201)), ([], []))
        self.assertTrue(origin.execs_of(204))

    def test_a_relative_path_only_from_where_the_file_is(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            open(os.path.join(d, "x"), "w").close()
            os.makedirs(os.path.join(d, "proc", "10"))
            os.symlink(d, os.path.join(d, "proc", "10", "cwd"))
            e = {"path": "./x", "pid": 100, "ppid": 10, "inode": os.stat(os.path.join(d, "x")).st_ino}
            self.assertEqual(origin.full_path(e, os.path.join(d, "proc")), os.path.join(d, "x"))
            self.assertEqual(origin.full_path({**e, "inode": 1}, os.path.join(d, "proc")), "./x")

    def test_the_program_is_its_file_and_not_the_link(self):
        with tempfile.TemporaryDirectory() as d:
            real, link = os.path.join(os.path.realpath(d), "real"), os.path.join(d, "link")
            open(real, "w").close()
            os.symlink(real, link)
            e = {"path": link, "pid": 1, "ppid": 1, "inode": os.stat(real).st_ino}
            self.assertEqual(origin.program_path(e), real)
            for other in ({**e, "inode": 1}, {**e, "inode": 0}):                  # no es ese fichero, o no se sabe
                self.assertEqual(origin.program_path(other), link)
            os.unlink(real)
            self.assertEqual(origin.program_path(e), link)

    def test_the_program_of_one_that_ran_nothing(self):
        self.put(an_exec(pid=10, start=5, path="/bin/bash", ktime=1000), an_exec(pid=10, start=5, path="/bin/otro", ktime=9000))
        born = {"start": 50, "ppid": 10, "parent_start": 5, "ktime": 5000}
        with mock.patch.object(origin, "born_of", lambda pid, start=None: born if pid == 100 else None):
            self.assertEqual(origin.program_of(100, 50, 99999), "/bin/bash")     # el que corría su padre al crearlo
        with mock.patch.object(origin, "born_of", lambda pid, start=None: {**born, "ppid": 100, "parent_start": 50}):
            # un libro que da vueltas acaba
            self.assertIsNone(origin.program_of(100, 50, 1))

    def test_how_it_is(self):
        self.ring.lost_n = 4
        self.assertEqual(origin.status(), {"exec": "on", "listen": "on", "fork": "no", "files": "no", "lost": 4})
        self.assertTrue(origin.watching("exec"))
        self.assertFalse(origin.watching("files"))
        self.assertIsNone(origin.owners([5]))
        self.assertIsNone(origin.closed_ports())
        origin.stop()
        self.assertIsNone(origin.status())
        self.assertEqual((origin.pump(), origin.lost()), (0, 0))

    def test_a_kernel_that_refuses_is_asked_once(self):
        origin.stop()
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(origin.os, "stat", side_effect=OSError("nada")) as st:
            self.assertFalse(origin.start())
            self.assertFalse(origin.start())
        self.assertEqual(st.call_count, 1)
        self.assertEqual(origin.status()["exec"], "nada")

    def test_the_origins_of_closed_ports_only_what_is_new(self):
        origin._state["fds"]["closed"] = [77]
        v4 = bytes(10) + b"\xff\xff" + bytes([203, 0, 113, 5])
        ports = [bpfring.struct.unpack("=H", struct.pack(">H", p))[0] for p in (22, 8080)]
        val = origin.CLOSED.pack(1, 500, 2, 0, *(ports + [0] * 14))
        with mock.patch.object(origin.b, "map_items", return_value={v4: val}), mock.patch.object(origin, "_close"):
            self.assertEqual(origin.closed_ports(), {"203.0.113.5": {22, 8080}})
            self.assertEqual(origin.closed_ports(), {})
            origin.stop_closed()
        self.assertNotIn("closed", origin.status())


class WhoListens(WithOrigin):
    def test_opened_and_closed(self):
        self.put(a_listen(), a_listen(inode=901, port=5555, netns=2))            # otra red: no es de este equipo
        self.assertEqual(bindtrace.LISTENS.opener(900, 3 * SEC), {"ago_s": 2.0, "pid": 100, "start": 50, "uid": 33, "cg2": 1,
                                                                  "family": "ipv4", "comm": "nc"})
        self.assertIsNone(bindtrace.LISTENS.opener(901))
        self.assertEqual(bindtrace.LISTENS.on_port(4444)["pid"], 100)
        self.put(a_listen(state=origin.TCP_CLOSE, ktime=2 * SEC, port=0))
        self.assertIsNone(bindtrace.LISTENS.on_port(4444))
        gone = bindtrace.LISTENS.closed()
        self.assertEqual([(g["port"], g["addr"], g["lasted_s"], g["inode"]) for g in gone], [(4444, "192.0.2.1", 1.0, 900)])
        self.assertEqual(bindtrace.LISTENS.closed(), [])

    def test_one_that_never_accepted_is_not_told(self):
        self.put(a_listen(), a_listen(state=origin.TCP_CLOSE, ktime=SEC + 1000), a_listen(state=origin.TCP_CLOSE, inode=5))
        self.assertEqual(bindtrace.LISTENS.closed(), [])

    def test_the_books_have_a_limit(self):
        n = bindtrace.BRIEF_MAX + 3
        self.put(*[a_listen(inode=i) for i in range(1, n + 1)])
        self.put(*[a_listen(inode=i, state=origin.TCP_CLOSE, ktime=2 * SEC) for i in range(1, n + 1)])
        self.assertEqual(len(bindtrace.LISTENS.closed()), bindtrace.BRIEF_MAX)
        with mock.patch.object(bindtrace, "MAX_BINDS", 2):
            self.put(*[a_listen(inode=i) for i in (1, 2, 3)])
        self.assertIsNone(bindtrace.LISTENS.opener(1))
        self.assertIsNotNone(bindtrace.LISTENS.opener(3))

    def test_who_opened_it_when_another_holds_it(self):
        op = {"pid": 5, "exe": "/opt/a", "comm": "a", "uid": 0, "unit": None, "ago_s": 1, "alive": False}
        self.assertEqual(portwatch._another(op, {9: "/opt/b"}), op)
        for same, owners in ((op, {5: "/opt/b"}), (op, {9: "/opt/a"}), ({**op, "pid": 1}, {9: "/opt/b"}),
                             ({**op, "exe": None}, {9: "/opt/b"}), (None, {9: "/opt/b"})):
            self.assertIsNone(portwatch._another(same, owners))
        f = {"detail": "x", "target": {}}
        portwatch.say_opener(f, op)
        self.assertIn("/opt/a", f["detail"])
        self.assertEqual(f["target"]["opened_by"], op)
        portwatch.say_opener(f2 := {"detail": "x", "target": {}}, None)
        self.assertEqual(f2, {"detail": "x", "target": {}})

    def test_the_owner_is_the_one_the_kernel_says(self):
        with mock.patch.object(origin, "owners", return_value={900: [{"pid": 7, "start": 3}]}), \
                mock.patch.object(portwatch, "_process", return_value={"pid": 7, "exe": "/opt/b"}):
            with mock.patch.object(portwatch, "_born", return_value=3):
                self.assertEqual(portwatch._owner(900)["pid"], 7)
            with mock.patch.object(portwatch, "_born", return_value=4):          # ese pid ya es otro
                self.assertEqual(portwatch._owner(900), {})

    def brief(self, port, addr="192.0.2.1", **who):
        got = []
        g = {"addr": addr, "port": port, "inode": 900, "uid": 33, "start": 50, "pid": 100}
        with mock.patch.object(portwatch, "_opened", return_value={"arx": False, "pid": 100, "exe": "/tmp/x", **who}), \
                mock.patch.object(portwatch, "_note", lambda rec, proto, wake: got.append(rec)), \
                mock.patch("arx.modules.baseline._ephemeral_range", return_value=(32768, 60999)), \
                mock.patch.object(portwatch, "_known", set()):
            portwatch._brief([g], set(), None, 1.0)
            portwatch._brief([g], {900}, None, 1.0)                              # visto ya en su vuelta: no se repite
        return got

    def test_one_that_was_open_between_two_looks(self):
        self.assertEqual([(r["port"], r["uid"], r["opener_start"], r.get("fleeting")) for r in self.brief(4444)],
                         [(4444, 33, 50, None)])
        self.assertTrue(self.brief(40000)[0]["fleeting"])
        self.assertEqual(self.brief(40000, "127.0.0.1"), [])
        self.assertEqual(self.brief(4444, arx=True), [])

    def test_a_port_the_kernel_picked_is_only_told(self):
        f = {"kind": "listen_ports", "sev": "med", "target": {"port": 40000, "proto": "tcp", "fleeting": True}}
        self.assertEqual(policy.classify(f)["tier"], 0)


class WhatRan(WithOrigin):
    def test_the_arguments_and_the_parent_come_from_the_exec(self):
        self.put(an_exec(pid=10, start=5, path="/bin/bash", argv=("bash", "-l"), ktime=1000),
                 an_exec(pid=10, start=5, path="/bin/despues", ktime=9 * SEC),
                 an_exec(argv=("true", "x"), ktime=2 * SEC, cut=True))
        ev = {"pid": 100, "ppid": 1, "parent_exe": "/sbin/init"}
        execwatch._from_kernel(ev, origin.execs_of(100)[0])
        self.assertEqual(ev, {"pid": 100, "argv": ["true", "x"], "argv_cut": True, "ppid": 10, "parent_exe": "/bin/bash",
                              "parent_title": "bash -l"})

    def test_a_parent_that_is_already_another_has_no_program(self):
        self.put(an_exec())
        ev = {}
        with mock.patch.object(execwatch, "_stat", return_value=("R", 999)), \
                mock.patch.object(execwatch.os, "readlink", return_value="/bin/ajeno"):
            execwatch._from_kernel(ev, origin.execs_of(100)[0])
        self.assertEqual(ev["parent_exe"], "")

    def test_a_service_program_that_left_nothing_else(self):
        self.put(an_exec(path="/no/hay/uno", argv=("uno",)), an_exec(path="/no/hay/dos", argv=("dos",)))
        with mock.patch.object(execwatch, "_service_of", return_value="web"):
            got = execwatch._from_ring(100, "")
            self.assertEqual([(e["exe"], e["argv"], e["unit"], e["ppid"], e["start"]) for e in got],
                             [("/no/hay/dos", ["dos"], "web", 10, 50), ("/no/hay/uno", ["uno"], "web", 10, 50)])
            self.assertTrue(all(e["partial"] and e["gone"] for e in got))        # para la historia, nunca para actuar
            self.assertEqual(execwatch._from_ring(100, ""), [])                  # una sola vez
            self.put(an_exec(path="/no/hay/tres"))
            self.assertEqual([e["exe"] for e in execwatch._from_ring(100, "")], ["/no/hay/tres"])
        self.put(an_exec(pid=101), an_exec(pid=102, ktime=1))
        with mock.patch.object(execwatch, "_service_of", return_value=None):
            self.assertEqual(execwatch._from_ring(101, ""), [])                  # no es de un servicio
        with mock.patch.object(execwatch, "_service_of", return_value="web"):
            self.assertEqual(execwatch._from_ring(102, ""), [])                  # viejo: ese número puede ser de otro

    def test_without_the_kernel_everything_goes_as_before(self):
        origin.stop()
        self.assertEqual((execwatch._ran(100), execwatch._from_ring(100, "")), ([], []))

    def test_whether_it_is_that_program(self):
        with tempfile.TemporaryDirectory() as d:
            real, link = os.path.join(os.path.realpath(d), "real"), os.path.join(d, "link")
            open(real, "w").close()
            os.symlink(real, link)
            e = {"path": link, "pid": 1, "ppid": 1, "inode": os.stat(real).st_ino}
            self.assertTrue(execwatch._is_program(e, real))
            self.assertFalse(execwatch._is_program({**e, "path": "/bin/otro"}, real))
            self.assertFalse(execwatch._is_program(e, None))


class TheThread(unittest.TestCase):
    def test_it_waits_for_others_too(self):
        ring_r, ring_w = os.pipe()
        r, w = os.pipe()
        ring = mock.Mock(fileno=lambda: ring_r, drain=lambda: [])
        d = bpfring.Dispatcher(ring)
        self.addCleanup(lambda: [os.close(x) for x in (ring_r, ring_w, w)])
        d.start()
        self.addCleanup(d.stop)
        seen = threading.Event()

        def handler(fd):
            os.read(fd, 10)
            seen.set()
        d.watch(r, handler)
        os.write(w, b"1")
        self.assertTrue(seen.wait(5))
        seen.clear()
        d.unwatch(r)
        time.sleep(0.05)
        os.write(w, b"1")
        self.assertFalse(seen.wait(0.2))
        d.watch(r, handler)
        self.assertTrue(seen.wait(5))
        os.close(r)                                                              # cerrado sin decirlo
        d._forget_closed()
        self.assertEqual(d.others, {})


class ClosedPorts(unittest.TestCase):
    def setUp(self):
        self.on = False
        patch(self, sensors, "_scan_closed", {"without": 0})
        patch(self, origin, "watching", lambda part: self.on)
        self.start = patch(self, origin, "start", mock.Mock(side_effect=lambda parts: setattr(self, "on", True)))
        self.stop = patch(self, origin, "stop_closed", mock.Mock(side_effect=lambda: setattr(self, "on", False)))
        patch(self, origin, "closed_ports", lambda: {"203.0.113.5": {1, 2}} if self.on else None)

    def test_only_without_nftables(self):
        with mock.patch.object(sensors.runcmd, "tool", return_value="/usr/sbin/nft"):
            self.assertEqual([sensors._closed_ports(False) for _ in range(sensors.SCAN_NO_NFT - 1)], [{}] * 2)
            self.start.assert_not_called()                                       # la tabla puede estar al llegar
            self.assertEqual(sensors._closed_ports(False), {"203.0.113.5": {1, 2}})
            self.assertEqual(sensors._closed_ports(True), {})
            self.stop.assert_called_once()
        with mock.patch.object(sensors.runcmd, "tool", return_value=None):
            self.assertEqual(sensors._closed_ports(False), {"203.0.113.5": {1, 2}})

    def test_they_feed_the_same_detector(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        env = mock.patch.dict(os.environ, ARX_STATE_DIR=d.name)                   # lo ya avisado es de esta prueba
        env.start()
        self.addCleanup(env.stop)
        for name, value in (("_scan_read", {"at": None, "nft": False}), ("_scan_from_nft", lambda: None),
                            ("_witness_ips", set)):
            patch(self, sensors, name, value)
        patch(self, sensors.recon, "local_ips", lambda: {"198.51.100.1"})
        n = sensors.SCAN_THRESHOLD
        now = time.time()
        few = {"203.0.113.7": set(range(1, n // 2 + 1)), "198.51.100.1": set(range(1, 99)), "127.0.0.1": set(range(1, 99))}
        with mock.patch.object(sensors, "_closed_ports", lambda nft: few):
            self.assertEqual(sensors.detect_port_scan([], now, set()), [])
        rest = {"203.0.113.7": set(range(n // 2 + 1, n + 1))}
        with mock.patch.object(sensors, "_closed_ports", lambda nft: rest):
            got = sensors.detect_port_scan([], now + 60, set())
        self.assertEqual([(f["kind"], f["target"]["ip"]) for f in got], [("port_scan", "203.0.113.7")])


class OpenConnections(unittest.TestCase):
    def cut(self, *dumps, **kw):
        with mock.patch.object(flowwatch, "dump_tcp", side_effect=list(dumps)), mock.patch.object(flowwatch, "close") as close:
            return flowwatch.cut_peer("203.0.113.5", **kw), close

    def test_closed_and_checked(self):
        a = {"dst": "203.0.113.5", "dport": 443, "uid": 33, "cookie": 1}
        b, other = {**a, "cookie": 2, "uid": 0}, {**a, "dst": "203.0.113.6", "cookie": 3}
        got, close = self.cut([a, b, other], [other])
        self.assertEqual(got, (2, 0))
        self.assertEqual([k["cookie"] for k in close.call_args[0][0]], [1, 2])
        self.assertEqual(self.cut([a, b], [b])[0], (1, 1))
        self.assertEqual(self.cut([a, b], [b], uid=33)[0], (1, 0))
        self.assertEqual(self.cut([a], None)[0], (0, 1))                         # no se ha podido mirar: sigue abierto
        self.assertEqual(self.cut(None)[0], (0, 1))
        got, close = self.cut([a], port=80)
        self.assertEqual(got, (0, 0))
        close.assert_not_called()

    def test_what_is_said_without_nftables(self):
        for got, says in (((2, 0), True), ((1, 1), False), ((0, 0), False)):
            with mock.patch.object(flowwatch, "cut_peer", return_value=got):
                self.assertEqual(bool(nft.close_open("203.0.113.5", 443)), says)
        self.assertIsNone(nft.close_open("203.0.113.5", None))

    def test_whether_this_kernel_can(self):
        for err, can in ((errno.ENOENT, True), (errno.EOPNOTSUPP, False), (errno.EINVAL, False), (errno.EPERM, None)):
            sock = mock.MagicMock()
            sock.__enter__.return_value.recv.return_value = struct.pack("=IHHIIi", 36, flowwatch.NLMSG_ERROR, 0, 0, 0, -err)
            with mock.patch.object(flowwatch.socket, "socket", return_value=sock), \
                    mock.patch.object(flowwatch.socket, "AF_NETLINK", 16, create=True):
                self.assertIs(flowwatch.can_close(), can, err)


def an_event(mask, pid, name=b"conf", pidfd=-1, handle=b"HHHHHHHH", fsid=5):
    info = struct.pack("=Q", fsid) + struct.pack("=Ii", len(handle), 1) + handle + name + b"\0"
    info += bytes(-(len(info) + 4) % 4)
    recs = authorwatch.INFO.pack(authorwatch.INFO_DFID_NAME, 0, len(info) + 4) + info
    recs += authorwatch.INFO.pack(authorwatch.INFO_PIDFD, 0, 8) + struct.pack("=i", pidfd)
    size = authorwatch.EVENT.size
    return authorwatch.EVENT.pack(size + len(recs), 3, 0, size, mask, -1, pid) + recs


class WhoWroteIt(WithOrigin):
    def setUp(self):
        super().setUp()
        authorwatch.stop()
        self.addCleanup(authorwatch.stop)
        self.addCleanup(authorwatch._state.update, authorwatch._fresh())
        authorwatch._state.update(authorwatch._fresh())
        authorwatch._queue.clear()
        self.addCleanup(authorwatch._queue.clear)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = os.path.realpath(d.name)
        self.path = os.path.join(self.dir, "conf")
        with open(self.path, "w") as f:
            f.write("x")
        authorwatch._state.update(wanted=frozenset([self.path]), trees=("/etc/arbol",), home=frozenset([".bashrc"]),
                                  handles={(1, b"HHHHHHHH"): {5: {self.dir}}})
        self.book = {}
        patch(self, sensors, "_writers_load", lambda: self.book)
        patch(self, sensors, "_writers_save", lambda: None)
        patch(self, sensors, "_boot_id", lambda: "b")

    def take(self, *raws):
        for ev in authorwatch.parse(b"".join(raws)):
            authorwatch._take(ev, {})

    def test_what_is_read_of_an_event(self):
        a, b = authorwatch.parse(an_event(0x8, 42, pidfd=9) + an_event(0x200, 43, b"otro"))
        self.assertEqual((a["mask"], a["pid"], a["pidfd"], a["key"], a["fsid"], a["name"]),
                         (0x8, 42, 9, (1, b"HHHHHHHH"), 5, "conf"))
        self.assertEqual(b["name"], "otro")
        self.assertEqual(authorwatch.parse(an_event(0x8, 42)[:30]), [])

    def test_what_is_wanted(self):
        for path, yes in ((self.path, True), (self.path + "x", False), ("/etc/arbol/a/b", True), ("/etc/arbolito", False),
                          ("/root/.bashrc", True), ("/home/ana/.bashrc", True), ("/home/ana/otro", False),
                          ("/home/ana/.config/systemd/user/x.service", True)):
            self.assertEqual(authorwatch._is_wanted(path), yes, path)

    def test_the_folders_are_those_a_program_can_write(self):
        with mock.patch.object(integrity, "groups", return_value={0: ["/proc/cmdline", "/sys/x/y", self.path]}):
            wanted, _trees, dirs = authorwatch._targets()
        self.assertIn(self.path, wanted)
        self.assertIn(self.dir, dirs)
        self.assertEqual([d for d in dirs if d.startswith(("/proc", "/sys")) or d == "/"], [])

    def test_one_that_has_ended_is_told_with_what_it_ran(self):
        self.put(an_exec(pid=4000000, path="/usr/bin/cp"))
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000), an_event(authorwatch.FAN_CLOSE_WRITE, 4000000, b"nada"))
        self.assertEqual(authorwatch.poll(), 1)
        w = self.book[self.path][0]
        self.assertEqual((w["exe"], w["uid"], w["auid"], w["ses"], w["ppid"], w["gone"], w["via"], w["op"]),
                         ("/usr/bin/cp", "0", "1000", "3", "10", True, "fanotify", "write"))
        self.assertEqual(w["ino"], str(os.stat(self.path).st_ino))
        self.assertIn("/usr/bin/cp", integrity.who(w))

    def test_one_nobody_knows_is_said_and_not_invented(self):
        self.put(an_exec(pid=4000000, path="/usr/bin/viejo", ktime=0))           # de hace demasiado: puede ser otro
        with mock.patch.object(authorwatch.time, "monotonic_ns", lambda: 10**15), \
                mock.patch.object(origin.time, "monotonic_ns", lambda: 10**15):
            self.take(an_event(authorwatch.FAN_DELETE, 4000000))
        authorwatch.poll()
        w = self.book[self.path][0]
        self.assertEqual((w["exe"], w["uid"], w["op"], w["gone"]), ("?", "?", "delete", True))
        self.assertIn("4000000", integrity.who(w))
        self.assertNotIn("?", explain._author_exe(w))

    def test_one_that_ran_nothing_has_the_program_of_its_creator(self):
        born = {"pid": 4000000, "start": 50, "ktime": time.monotonic_ns(), "ppid": 10, "parent_start": 5, "uid": 0, "auid": None,
                "ses": 3, "ago_s": 0.1}
        with mock.patch.object(origin, "born_of", return_value=born), mock.patch.object(origin, "program_of", return_value="/bin/bash"):
            self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        authorwatch.poll()
        w = self.book[self.path][0]
        self.assertEqual((w["exe"], w["comm"], w["auid"], w["gone"]), ("/bin/bash", "bash", "4294967295", True))

    def test_the_program_at_the_moment_of_writing(self):
        runs, tick = [(10.0, "/bin/a"), (20.0, "/bin/b")], authorwatch.TICK_S
        for written, exe, other in ((15.0, "/bin/a", None), (25.0, "/bin/b", None), (20.0 + tick / 2, "/bin/b", "/bin/a")):
            e = {"exe": "/bin/b"}
            authorwatch._which_program(e, runs, written)
            self.assertEqual((e["exe"], e.get("or_exe")), (exe, other), written)
        w = {"exe": "/bin/b", "or_exe": "/bin/a", "pid": "1", "uid": "0"}
        for said in (integrity.who(w), explain._author_exe(w)):
            self.assertIn("/bin/a", said)
            self.assertIn("/bin/b", said)

    def test_arx_and_its_orders_are_not_told(self):
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, os.getpid()))
        self.put(an_exec(pid=4000000, ppid=os.getpid()))
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        self.assertEqual((authorwatch.poll(), self.book), (0, {}))

    def test_a_change_is_told_once_and_the_queue_has_a_limit(self):
        who = {"pid": "1", "exe": "/bin/a", "runs": []}
        for _ in range(3):
            authorwatch.note(self.path, who, False)
        self.assertEqual(len(authorwatch._queue), 1)
        with mock.patch.object(authorwatch, "QUEUE_MAX", 2):
            authorwatch.note(self.path, who, True)
            authorwatch.note(self.path, {**who, "pid": "2"}, False)
        self.take(an_event(authorwatch.FAN_Q_OVERFLOW, 0))
        st = authorwatch.status()
        self.assertEqual((st["dropped"], st["overflow"]), (1, 1))


class WhatDoctorSays(unittest.TestCase):
    def test_the_programs(self):
        self.assertEqual(doctor._origin_notes(None), ("", 0))
        on = dict.fromkeys(("exec", "fork", "listen", "files"), "on")
        self.assertEqual(doctor._origin_notes({**on, "closed": "kprobe"}), ("", 0))
        note, lost = doctor._origin_notes({**on, "exec": "no BTF", "files": "no BTF", "lost": 7})
        self.assertEqual((note.count("no BTF"), lost), (1, 7))

    def test_who_changes_the_files(self):
        base = {"dirs": 9, "unmarked": 0, "overflow": 0, "dropped": 0}
        self.assertEqual(doctor._authors_note({**base, "mode": "off"}), ("", doctor.OK))
        self.assertIn("auditd", doctor._authors_note({**base, "mode": "auditd"})[0])
        self.assertEqual(doctor._authors_note({**base, "mode": "on"})[1], doctor.OK)
        for st, says in (({"mode": "Function not implemented"}, "Function not implemented"), ({"mode": "on", "overflow": 3}, "3"),
                         ({"mode": "swept", "dropped": 12}, "12")):
            note, how = doctor._authors_note({**base, **st})
            self.assertEqual(how, doctor.WARN)
            self.assertIn(says, note)


if __name__ == "__main__":
    unittest.main()

"""0.1.3 · quién escucha, quién cambió un fichero y qué ejecutó lo que dura muy poco: lo que se hace con lo que cuenta el
núcleo. Con el núcleo de verdad, test_013_origen_root."""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import json  # noqa: E402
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
from arx.modules.response import netmem, nft, policy  # noqa: E402

TICK = origin._TICK_NS
SEC = 10**9


def patch(case, target, name, value):
    p = mock.patch.object(target, name, value)
    case.addCleanup(p.stop)
    return p.start()


def an_exec(pid=100, start=50, path="/usr/bin/true", argv=("true",), ppid=10, pstart=5, ktime=None, uid=0, auid=1000, ses=3,
            cut=False, script=False, inode=7, cg2=1, coarse=None):
    args = b"".join(a.encode() + b"\0" for a in argv)
    coarse = coarse if coarse is not None else origin.dates_now() if ktime is None else ktime
    ktime = time.monotonic_ns() if ktime is None else ktime
    head = struct.pack("<IIQQQQQIIQII", bpfring.KIND_EXEC, len(args) + (5000 if cut else 0), ktime, start * TICK, pid << 32 | pid,
                       uid, cg2, ppid, auid, pstart * TICK, ses, int(script))
    return (head + os.path.basename(path)[:15].encode().ljust(16, b"\0") + struct.pack("<QQ", inode, coarse)
            + path.encode().ljust(origin.PATH, b"\0") + args)


def a_listen(state=origin.TCP_LISTEN, pid=100, inode=900, port=4444, ktime=SEC, start=50, uid=33, netns=1, cg2=1,
             addr=(192, 0, 2, 1)):
    raw = struct.pack("<IIQQQQQQII", bpfring.KIND_LISTEN, state, ktime, pid << 32 | pid, uid, cg2, inode, start * TICK, 2, port)
    return raw + b"nc".ljust(16, b"\0") + bytes(addr).ljust(16, b"\0") + struct.pack("<Q", netns)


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
        origin._state["dates_why"] = None
        execwatch._judged.clear()

    def put(self, *raws):
        self.ring.raws += raws
        return origin.pump()

    def born(self, pid, ktime, ppid=10, start=50, pstart=5, uid=0, coarse=None):
        """El núcleo apuntó de quién nació `pid`; de los demás no consta."""
        if "fork" not in origin._state["fds"]:
            origin._state["fds"]["fork"], origin._state["why"]["fork"] = [], None
            self.births = {}
            patch(self, origin, "born_of", lambda p, s=None: self.births.get(p) if s in (None, (self.births.get(p) or {}).get(
                "start")) else None)
        self.births[pid] = {"pid": pid, "start": start, "ktime": ktime, "coarse": ktime if coarse is None else coarse,
                            "ppid": ppid, "parent_start": pstart, "uid": uid,
                            "auid": None, "ses": 3, "ago_s": 0.1}


class SudoThatEnded(WithOrigin):
    """Un sudo que termina antes de que journald mire su /proc: qué programa era lo dice lo que vio el núcleo."""
    DENIED = "www-data : user NOT in sudoers ; TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/id"

    def setUp(self):
        super().setUp()
        self.now = time.monotonic_ns()
        self.put(an_exec(path="/usr/bin/sudo", ktime=self.now - 5 * SEC), an_exec(pid=101, path="/usr/bin/logger",
                                                                                  ktime=self.now - 5 * SEC))
        for pid in (100, 101):
            self.born(pid, self.now - 6 * SEC)
        patch(self, origin, "_same_file", lambda e: e["path"])
        patch(self, sensors, "_boot_id", lambda: "b0-0t")     # el núcleo lo escribe con guiones; journald, sin ellos
        patch(self, sensors, "sshd_exes_filter", lambda: None)
        patch(self, sensors, "_service_account", lambda u: u == "www-data")
        self.addCleanup(sensors._local_auth.clear)
        sensors._local_auth.clear()

    def entry(self, **kw):
        mono, wall = self.now // 1000, time.time_ns() // 1000
        e = {"MESSAGE": self.DENIED, "SYSLOG_IDENTIFIER": "sudo", "_PID": "100", "_BOOT_ID": "b00t", "_UID": "33",
             "_SOURCE_REALTIME_TIMESTAMP": str(wall - 4_000_000), "__REALTIME_TIMESTAMP": str(wall),
             "__MONOTONIC_TIMESTAMP": str(mono), **kw}
        return {k: v for k, v in e.items() if v is not None}

    def read(self, e):
        self.assertEqual(sensors._sshd_entries(json.dumps(e)), [])   # nunca es una línea de sshd
        got, sensors._local_auth[:] = list(sensors._local_auth), []
        return got

    def test_it_counts_if_the_kernel_saw_it_was_sudo(self):
        for e in (self.entry(), self.entry(_COMM="sudo"), self.entry(_COMM="sudo", _EXE="/usr/bin/sudo", _PID="7")):
            self.assertEqual(self.read(e), [("sudo", self.DENIED)])

    def test_and_if_not_it_does_not(self):
        early = str(time.time_ns() // 1000 - 5_500_000)
        for kw in ({"_PID": "101"}, {"_PID": "102"}, {"_PID": None}, {"_BOOT_ID": "otro"}, {"_EXE": "/usr/bin/logger"},
                   {"_SOURCE_REALTIME_TIMESTAMP": None}, {"_SOURCE_REALTIME_TIMESTAMP": early},
                   {"_PID": "101", "SYSLOG_IDENTIFIER": ["sudo", "x"]}, {"_PID": "101", "_COMM": "sudo"}):
            self.assertEqual(self.read(self.entry(**kw)), [], kw)

    def test_every_sudo_and_su_counts_as_what_it_is(self):
        """También sudo-rs, con su nombre o en la carpeta donde lo pone Ubuntu."""
        for exe, comm, kind in (("/usr/bin/sudo-rs", "sudo-rs", "sudo"), ("/usr/bin/sudo.ws", "sudo.ws", "sudo"),
                                ("/usr/lib/cargo/bin/sudo", "sudo", "sudo"), ("/usr/lib/cargo/bin/su", "su", "su"),
                                ("/usr/bin/su-rs", "su-rs", "su")):
            self.assertEqual(self.read(self.entry(_EXE=exe, _COMM=comm, SYSLOG_IDENTIFIER=comm)), [(kind, self.DENIED)])
        self.assertEqual(self.read(self.entry(_EXE="/usr/local/bin/sudo-rs", _COMM="sudo-rs")), [])

    def test_an_entry_with_odd_fields_does_not_stop_the_reading(self):
        """journald da una lista de octetos cuando un campo no es texto: esa entrada no cuenta, y las demás sí."""
        odd = [47, 116, 109, 112, 47, 255]
        good = self.entry()
        text = "\n".join(json.dumps(e) for e in (self.entry(_EXE=odd, _PID="7"), self.entry(_EXE=odd, _COMM="smbd"),
                                                self.entry(_EXE=odd, _PID=odd), self.entry(_EXE={"a": 1}, _PID="7"), good))
        self.assertEqual(sensors._sshd_entries(text), [])
        self.assertEqual(sensors._local_auth[-1:], [("sudo", self.DENIED)])
        self.assertEqual({k for k, _m in sensors._local_auth}, {"sudo"})
        with mock.patch.object(origin, "ran_by", side_effect=RuntimeError("x")), \
                mock.patch.object(sensors.vitals, "swallowed") as told:
            self.assertIsNone(sensors._exe_when_sent(good))
        told.assert_called_once()

    def test_the_follower_goes_on_after_an_odd_one(self):
        patch(self, sensors, "_follow_wake", [lambda _k: None])
        saved = dict(sensors._follow)
        self.addCleanup(sensors._follow.update, saved)
        sensors._follow.update(proc=None, lines=[], lost=0, cursor=None, lock=threading.Lock())
        out = [json.dumps(self.entry(_EXE=[255], _PID="7", _COMM=c, __CURSOR=c)) for c in ("sudo", "sshd", "auditd")]
        sensors._follow_reader(mock.Mock(stdout=[*out, json.dumps(self.entry(__CURSOR="last"))]))
        self.assertEqual((sensors._follow["cursor"], sensors._follow["lost"]), ("last", 0))
        self.assertEqual([e["_EXE"] for e in sensors._follow["lines"] if isinstance(e.get("_EXE"), str)], ["/usr/bin/sudo"])

    def test_the_follower_wakes_and_keeps_only_those(self):
        woken = []
        patch(self, sensors, "_follow_wake", [woken.append])
        patch(self, sensors, "_win_read", lambda _name, new: new)     # su ventana, no la que dejó otra pasada
        patch(self, sensors, "_win_write", lambda _name, _win: None)
        saved = dict(sensors._follow)
        self.addCleanup(sensors._follow.update, saved)
        sensors._follow.update(proc=None, lines=[], lost=0, cursor=None, lock=threading.Lock())
        sensors._follow_reader(mock.Mock(stdout=[json.dumps(self.entry(_PID=p, __CURSOR=p)) for p in ("100", "101")]))
        self.assertEqual((woken, sensors._follow["cursor"], sensors._follow["lost"]), (["login"], "101", 0))
        self.assertEqual([(e["_EXE"], e["_COMM"]) for e in sensors._follow["lines"]], [("/usr/bin/sudo", "sudo")])
        self.assertEqual(sensors._sshd_entries_from(sensors._follow["lines"]), [])
        found = sensors.local_auth_findings(now=1000.0)
        self.assertEqual([(f["sev"], f["target"]["user"]) for f in found], [("high", "www-data")])

    def test_the_journal_is_asked_by_name_too(self):
        cmd = " ".join(sensors._follow_cmd(None))
        names = ("sudo", "sudo-rs", "sudo.ws", "su", "su-rs")
        self.assertIn(" " + " ".join(f"SYSLOG_IDENTIFIER={n}" for n in names) + " + ", cmd)
        self.assertIn(" ".join(f"_COMM={n}" for n in names), cmd)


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

    def a_child(self):
        """El 10 ejecutó bash, creó el 100 dos segundos después, y el 100 no ejecutó nada. Qué hora es."""
        now = time.monotonic_ns()
        self.put(an_exec(pid=10, start=5, path="/bin/bash", ktime=now - 5 * SEC))
        self.born(100, now - 3 * SEC)
        return now

    def test_the_program_of_one_that_ran_nothing(self):
        now = self.a_child()
        self.assertEqual(origin.program_of(100, 50, now), "/bin/bash")
        self.born(101, now - 2 * SEC, ppid=100, pstart=50)                       # y el de uno creado por ese
        self.assertEqual(origin.program_of(101, 50, now), "/bin/bash")
        self.born(102, now, ppid=102, pstart=50)                                 # un libro que da vueltas acaba
        self.assertIsNone(origin.program_of(102, 50, now))

    def test_who_had_a_number_when_it_was_sent(self):
        """El programa de un proceso que ya no está, a la hora de su mensaje: solo si consta todo."""
        now = time.monotonic_ns()
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(os.path.realpath(d), "su")
            open(real, "w").close()
            ino = os.stat(real).st_ino
            self.put(an_exec(path=real, inode=ino, ktime=now - 5 * SEC), an_exec(path="/bin/bash", ktime=now - 2 * SEC))
            self.assertIsNone(origin.ran_by(100, now - 4 * SEC))                 # no se le vio nacer
            self.born(100, now - 6 * SEC)
            self.assertEqual(origin.ran_by(100, now - 4 * SEC), real)
            self.assertIsNone(origin.ran_by(100, now - 5 * SEC - 1))             # justo antes de ejecutarlo
            self.assertIsNone(origin.ran_by(100, now - SEC))                     # luego ejecutó otro
            self.born(101, now - 4 * SEC, ppid=100, pstart=50)                   # el que creó y no ejecutó nada
            self.assertEqual(origin.ran_by(101, now), real)
            self.put(an_exec(pid=102, path=real, inode=ino + 1, ktime=now - 5 * SEC),
                     an_exec(pid=103, path=real, inode=ino, ktime=now - 5 * SEC, script=True))
            for pid in (102, 103):                                               # otro fichero en esa ruta; un guion
                self.born(pid, now - 6 * SEC)
                self.assertIsNone(origin.ran_by(pid, now - 4 * SEC))
            self.born(100, now - 3 * SEC, start=90)                              # el número ya es de otro
            self.assertIsNone(origin.ran_by(100, now - 4 * SEC))
            self.assertIsNone(origin.ran_by(100, now))

    def test_what_its_creator_ran_later_is_not_its_program(self):
        now = self.a_child()
        self.put(an_exec(pid=10, start=5, path="/bin/otro", ktime=now - SEC))
        self.assertEqual(origin.program_of(100, 50, now), "/bin/bash")
        self.assertEqual(origin.program_of(10, 5, now), "/bin/otro")

    def test_with_records_lost_in_between_it_is_not_known(self):
        now = self.a_child()
        for since, until, told in ((now - 4 * SEC, now - 3.5 * SEC, False), (now - 2 * SEC, now - SEC, False),
                                   (now - 9 * SEC, now - 8 * SEC, True)):        # entre el exec y el fork; después; antes de todo
            origin._state["gaps"] = [(since, until)]
            self.assertEqual(origin.program_of(100, 50, now), "/bin/bash" if told else None)
        self.ring.lost_n += 1                                                    # el tramo lo abre la propia lectura
        origin._state.update(gaps=[], whole_at=now - 2 * SEC)
        origin.pump()
        self.assertIsNone(origin.program_of(100, 50, now))
        self.assertEqual(origin.program_of(100, 50, now - int(2.5 * SEC)), "/bin/bash")

    def test_with_records_forgotten_it_is_not_known(self):
        now = self.a_child()
        with mock.patch.object(origin, "EXECS_MAX", 2):
            self.put(an_exec(pid=100, path="/bin/sed", ktime=now - 2 * SEC))
            self.assertEqual(origin.program_of(100, 50, now), "/bin/sed")
            self.put(an_exec(pid=200, ktime=now - SEC), an_exec(pid=201, ktime=now - SEC))   # salen el del 10 y el del 100
        self.assertEqual(origin.execs_of(100), [])
        self.assertIsNone(origin.program_of(100, 50, now))
        origin._execs.clear()
        origin._state["forgot"] = 0
        self.put(an_exec(pid=10, start=5, path="/bin/bash", ktime=now - 5 * SEC))
        self.assertEqual(origin.program_of(100, 50, now - 2 * SEC), "/bin/bash")
        self.put(*[an_exec(pid=100, path=f"/bin/p{i}", ktime=now - 2 * SEC + i) for i in range(origin.PER_PID + 1)])
        self.assertIsNone(origin.program_of(100, 50, now - 2 * SEC))             # de los suyos, el más viejo también se fue

    def test_what_happened_before_looking_is_not_known(self):
        now = self.a_child()
        for since, told in ((now - 6 * SEC, "/bin/bash"), (now - 4 * SEC, None), (now - 2 * SEC, None)):
            origin._state["since"] = since
            self.assertEqual(origin.program_of(100, 50, now), told)
        with mock.patch.object(origin, "_exe_now", return_value="/bin/bash"):    # vivo y sin ejecutar otro: es el que tiene
            self.assertEqual(origin.program_of(100, 50, now - SEC), "/bin/bash")
            self.assertIsNone(origin.program_of(100, 50, now - 3 * SEC))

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
        self.assertEqual(bindtrace.LISTENS.opener(900, 3 * SEC), {"ago_s": 2.0, "ktime": SEC, "pid": 100, "start": 50, "uid": 33,
                                                                  "cg2": 1, "family": "ipv4", "comm": "nc"})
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

    def test_one_port_at_two_addresses(self):
        self.put(a_listen(), a_listen(pid=200, inode=901, addr=(192, 0, 2, 2)))
        self.assertIsNone(bindtrace.LISTENS.on_port(4444))                       # no se sabe por cuál se pregunta
        self.assertEqual([bindtrace.LISTENS.on_port(4444, f"192.0.2.{n}")["pid"] for n in (1, 2)], [100, 200])
        self.put(a_listen(pid=100, inode=901, addr=(192, 0, 2, 2)))              # los dos, el mismo programa
        self.assertEqual(bindtrace.LISTENS.on_port(4444)["pid"], 100)

    def test_the_program_that_opened_it_is_the_one_of_then(self):
        now = time.monotonic_ns()
        self.put(an_exec(path="/bin/a", ktime=now - 3 * SEC), a_listen(ktime=now - 2 * SEC),
                 an_exec(path="/bin/b", ktime=now - SEC))
        with mock.patch.object(bindtrace, "describe", lambda rec: {**rec, "alive": True, "exe": "/bin/b"}):
            self.assertEqual(portwatch._opened(bindtrace.LISTENS.opener(900))["exe"], "/bin/a")
            origin._state["gaps"] = [(now - 3 * SEC, now)]
            self.assertIsNone(portwatch._opened(bindtrace.LISTENS.opener(900))["exe"])

    def test_who_opened_it_when_another_holds_it(self):
        op = {"pid": 5, "exe": "/opt/a", "comm": "a", "uid": 0, "unit": None, "ago_s": 1, "alive": False}
        self.assertEqual(portwatch._another(op, {9: "/opt/b"}), op)
        for same, owners in ((op, {5: "/opt/b"}), (op, {9: "/opt/a"}), ({**op, "pid": 1}, {9: "/opt/b"}),
                             ({**op, "exe": None}, {9: "/opt/b"}), (None, {9: "/opt/b"}),
                             (op, {9: "/opt/a (deleted)"}), ({**op, "exe": "/opt/a (deleted)"}, {9: "/opt/a"})):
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


    def test_a_descriptor_of_any_number(self):
        import fcntl
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        resource.setrlimit(resource.RLIMIT_NOFILE, (4096 if hard == resource.RLIM_INFINITY else min(4096, hard), hard))
        r, w = os.pipe()
        high = fcntl.fcntl(r, fcntl.F_DUPFD, 1500)
        self.addCleanup(lambda: [os.close(x) for x in (r, w, high)])
        os.write(w, b"1")
        self.assertEqual(bpfring.Dispatcher._ready([r], {high: None}), {r, high})
        shut = os.dup(r)
        os.close(shut)
        with self.assertRaises(OSError) as e:                                    # uno cerrado se dice: no da vueltas
            bpfring.Dispatcher._ready([r], {shut: None})
        self.assertEqual(e.exception.errno, errno.EBADF)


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
        self.assertTrue(got[0]["target"]["unconfirmed"])
        conns = [{"remote_ip": "203.0.113.7", "local_port": p, "state": "ESTABLISHED"} for p in range(1, n + 1)]
        with mock.patch.object(sensors, "_closed_ports", lambda nft: {}):
            self.assertEqual(sensors.detect_port_scan([{**c, "state": "SYN_RECV"} for c in conns], now + 70, set(range(1, n + 1))), [])
            more = sensors.detect_port_scan(conns, now + 80, set(range(1, n + 1)))
            self.assertEqual(sensors.detect_port_scan(conns, now + 90, set(range(1, n + 1))), [])
        self.assertEqual([(f["target"].get("handshake"), f["target"].get("unconfirmed")) for f in more], [(True, None)])
        self.assertNotEqual(more[0]["fp_key"], got[0]["fp_key"])                 # dice algo nuevo: no se calla por repetido
        self.assertEqual([netmem.source_confirmed(f) for f in (*got, *more)], [False, True])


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
        authorwatch._state.update(authorwatch._fresh(), drained=origin.dates_now(), offset=origin.dates_offset())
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

    def ended(self, path="/usr/bin/cp", ago=2 * SEC, **kw):
        """El 4000000 ejecutó `path`, y ya no está."""
        ktime = time.monotonic_ns() - ago
        self.born(4000000, ktime - SEC)
        self.put(an_exec(pid=4000000, path=path, ktime=ktime, **kw))

    def write(self):
        with open(self.path, "a") as f:
            f.write("x")

    def told(self):
        authorwatch.poll()
        return self.book[self.path][-1]

    def test_one_that_has_ended_is_told_with_what_it_ran(self):
        self.ended()
        self.write()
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
        now = time.monotonic_ns()
        self.put(an_exec(pid=10, start=5, path="/bin/bash", ktime=now - 3 * SEC))
        self.born(4000000, now - 2 * SEC)
        self.write()
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        w = self.told()
        self.assertEqual((w["exe"], w["comm"], w["auid"], w["gone"]), ("/bin/bash", "bash", "4294967295", True))
        self.assertNotIn("_start", w)

    def test_without_the_record_the_program_is_not_said(self):
        """Falta el tramo de su creación a lo que escribió: el del creador sería una suposición."""
        now = time.monotonic_ns()
        for lack in ({"gaps": [(now - SEC, now)]}, {"since": now - SEC}, {"forgot": now - SEC}):
            origin._state.update(gaps=[], since=0, forgot=0)
            origin._execs.clear()
            self.put(an_exec(pid=10, start=5, path="/bin/bash", ktime=now - 3 * SEC))
            self.born(4000000, now - 2 * SEC)
            origin._state.update(lack)
            self.write()
            self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
            w = self.told()
            self.assertEqual((w["exe"], w["uid"], w["pid"]), ("?", "0", "4000000"), lack)
            self.assertNotIn("bash", integrity.who(w))

    def test_what_it_ran_after_writing_did_not_write(self):
        self.ended("/bin/a")
        self.write()
        time.sleep(0.05)
        self.put(an_exec(pid=4000000, path="/bin/b"))
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        w = self.told()
        self.assertEqual((w["exe"], w["comm"], w.get("or_exe")), ("/bin/a", "a", None))

    def test_the_programs_of_a_while(self):
        """De un cambio sin fecha solo se sabe entre qué dos momentos fue."""
        now = time.monotonic_ns()
        self.put(an_exec(path="/bin/a", ktime=now - 9 * SEC), an_exec(path="/bin/b", ktime=now - 5 * SEC))
        ran = lambda since, until: origin.programs_at(100, 50, origin.When(now - since * SEC, None, now - until * SEC))  # noqa: E731
        self.assertEqual(ran(6, 0), ["/bin/a", "/bin/b"])
        self.assertEqual(ran(4, 0), ["/bin/b"])
        self.assertEqual(ran(8, 6), ["/bin/a"])
        self.assertEqual(ran(12, 0), [])                                         # antes del primero que consta, no se sabe
        origin._state["gaps"] = [(now - 3 * SEC, now - 2 * SEC)]
        self.assertEqual(ran(6, 0), [])
        self.assertEqual(ran(6, 4), ["/bin/a", "/bin/b"])

    def test_the_order_is_that_of_the_clock_of_the_dates(self):
        """El reloj de las fechas va varios saltos atrasado: lo que se ejecutó antes del cambio parece, por su hora, posterior."""
        now, step = time.monotonic_ns(), 4_000_000
        lo = now - 5 * SEC
        when = origin.When(lo, lo, now)
        for ktime, coarse, fine, ran in (
                (lo + 3 * step, lo - step, False, ["/bin/b"]),                   # antes
                (lo + 3 * step, lo, False, ["/bin/a", "/bin/b"]),                # en el mismo salto
                (lo + 3 * step, lo + step, False, ["/bin/a"]),                   # después
                (lo - 1, lo - step, False, ["/bin/b"]),
                (lo + 3 * step, lo - step, True, ["/bin/a", "/bin/b"]),          # la fecha pudo ser la del reloj de verdad
                (lo - 1, lo - step, True, ["/bin/b"]),
                (lo + 3 * step, lo + step, True, ["/bin/a"]),
                (lo + 3 * step, 0, False, ["/bin/a", "/bin/b"]),                 # un núcleo que no da ese reloj
                (now + step, 0, False, ["/bin/a"])):
            origin._execs.clear()
            origin._state["fine_dates"] = fine
            self.put(an_exec(path="/bin/a", ktime=now - 10 * SEC), an_exec(path="/bin/b", ktime=ktime, coarse=coarse))
            self.assertEqual(origin.programs_at(100, 50, when), ran, (ktime - lo, coarse, fine))

    TK = {"seq": 0xFFFF800011110000, "sec": 0xFFFF800011110078, "to_mono": 0xFFFF800011110088,
          "shifted": 0xFFFF800011110028, "shift": 0xFFFF800011110024}

    def changed_by(self, *runs):
        """Escribe un proceso que ejecutó `runs`: (ruta, a cuánto de la fecha del cambio, qué decía entonces el otro reloj)."""
        self.ended("/bin/a")
        self.write()
        time.sleep(0.05)
        lo = authorwatch._moment(os.stat(self.path).st_ctime_ns).lo
        self.put(*[an_exec(pid=4000000, path=p, ktime=lo + d, coarse=0 if c is None else lo + c) for p, d, c in runs])
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        w = self.told()
        self.assertNotIn("late", w)
        return w["exe"], w["comm"], w.get("or_exe")

    def test_a_program_that_wrote_with_the_clock_of_the_dates_behind(self):
        self.assertEqual(self.changed_by(("/bin/b", 12_000_000, -4_000_000)), ("/bin/b", "b", None))

    def test_a_program_of_the_same_step_and_one_of_after(self):
        self.assertEqual(self.changed_by(("/bin/b", 12_000_000, 0), ("/bin/c", 20_000_000, 4_000_000)), ("/bin/b", "b", "/bin/a"))

    def test_without_that_clock_all_that_it_ran_until_it_was_read(self):
        self.assertEqual(self.changed_by(("/bin/b", 12_000_000, None)), ("/bin/b", "b", "/bin/a"))

    def test_without_that_clock_and_more_than_two(self):
        self.assertEqual(self.changed_by(("/bin/b", 12_000_000, None), ("/bin/c", 14_000_000, None)), ("?", "?", None))

    def test_when_a_change_was(self):
        now, off = time.monotonic_ns(), origin.dates_offset()
        authorwatch._state.update(drained=now - 10 * SEC, offset=off)
        stamp = now - 5 * SEC + off
        stamp += stamp % 10 == 0
        when = authorwatch._moment(stamp)
        self.assertEqual((when.lo, when.hi), (stamp - off, stamp - off))
        second = (now + off) // SEC * SEC                                        # un sistema de ficheros que solo guarda segundos
        when = authorwatch._moment(second)
        self.assertGreaterEqual(when.hi - when.lo, SEC - 1)
        for old, drained, offset in ((stamp - 9 * SEC, now - 10 * SEC, off), (stamp, now - 4 * SEC, off), (stamp, now - 10 * SEC, off - SEC),
                                     (stamp + 60 * SEC, now - 10 * SEC, off)):   # de antes, con la hora cambiada, o del futuro
            authorwatch._state.update(drained=drained, offset=offset)
            when = authorwatch._moment(old)
            self.assertEqual((when.lo, when.hi), (drained, None), old)

    def test_who_had_that_number(self):
        lo = time.monotonic_ns() - 5 * SEC
        dated, undated = origin.When(lo, lo, lo + SEC), origin.When(lo, None, lo + SEC)
        for ktime, coarse, when, had in ((lo - 1, lo - 9, dated, True), (lo + 9, lo - 9, dated, True), (lo + 9, lo, dated, True),
                                         (lo + 9, lo + 1, dated, False), (lo + 9, 0, dated, False), (lo - 1, 0, dated, True),
                                         (lo - 1, lo - 9, undated, True), (lo + 9, lo, undated, False)):
            self.born(100, ktime, coarse=coarse)
            self.assertEqual(origin.had_number(100, 50, when), had, (ktime - lo, coarse and coarse - lo, when.hi))
        self.births.clear()                                                      # sin su nacimiento, lo que diga /proc
        boot = time.clock_gettime_ns(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)) - time.monotonic_ns()
        at = (lo + boot) // TICK
        self.assertEqual([origin.had_number(100, at + n, dated) for n in (-2, 1)], [True, False])

    def test_a_program_with_and_without_that_clock(self):
        """Donde el núcleo no acepta el programa que lo lee, se carga sin él y se dice."""
        off = dict.fromkeys(("start", "group_leader", "tgid", "pid", "real_parent", "mm", "arg_start", "arg_end", "interp",
                             "filename"), 8)
        for prog in (lambda tk: origin.exec_program(off, 3, 4, 5, tk), lambda tk: origin.fork_program(off, 3, tk)):
            self.assertNotEqual(prog(self.TK), prog(None))
            self.assertEqual([origin.b.ld_imm64(3, self.TK["seq"]) in prog(tk) for tk in (self.TK, None)], [True, False])
        tried = []

        def load(tk):
            tried.append(tk)
            if tk:
                raise OSError("no")
        origin._state.update(dates=self.TK, dates_why=None)
        origin._with_dates(load)
        self.assertEqual(tried, [self.TK, None])
        self.assertEqual(origin.status()["dates"], "no")

    def test_a_clock_that_cannot_be_that_one(self):
        now = time.monotonic_ns()
        for coarse, taken in ((now, now), (now - 9_000_000, now - 9_000_000), (now + 1, 0), (now - SEC, 0), (0, 0)):
            self.assertEqual(origin._coarse(now, coarse), taken)

    def test_the_two_programs_are_said(self):
        w = {"exe": "/bin/b", "or_exe": "/bin/a", "pid": "1", "uid": "0"}
        for said in (integrity.who(w), explain._author_exe(w)):
            self.assertIn("/bin/a", said)
            self.assertIn("/bin/b", said)

    def test_arx_and_its_orders_are_not_told(self):
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, os.getpid()))
        self.ended(ppid=os.getpid())
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        self.assertEqual((authorwatch.poll(), self.book), (0, {}))

    def test_a_change_is_told_once_and_the_queue_has_a_limit(self):
        who = {"pid": "1", "exe": "/bin/a"}
        for _ in range(3):
            authorwatch.note(self.path, who, False)
        self.assertEqual(len(authorwatch._queue), 1)
        with mock.patch.object(authorwatch, "QUEUE_MAX", 2):
            authorwatch.note(self.path, who, True)
            authorwatch.note(self.path, {**who, "pid": "2"}, False)
        self.take(an_event(authorwatch.FAN_Q_OVERFLOW, 0))
        st = authorwatch.status()
        self.assertEqual((st["dropped"], st["overflow"]), (1, 1))

    def test_the_last_one_told_may_not_be_the_last_that_wrote(self):
        """El aviso de lo último pudo perderse: de otro fichero, o con el contenido escrito después, no es de quien consta."""
        self.ended()
        self.write()
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        authorwatch.poll()
        self.assertEqual([w["exe"] for w in sensors.authors_of(self.path)], ["/usr/bin/cp"])
        with open(self.path + ".n", "w") as f:                                   # otro fichero en su lugar
            f.write("y")
        old = os.stat(self.path).st_mtime
        os.utime(self.path + ".n", (old, old))
        os.replace(self.path + ".n", self.path)
        self.assertEqual(sensors.authors_of(self.path), [])

    def test_one_written_again_and_not_told(self):
        self.ended()
        self.write()
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        authorwatch.poll()
        time.sleep(0.05)
        self.write()
        self.assertEqual(sensors.authors_of(self.path), [])

    def test_a_change_of_owner_does_not_change_who_wrote(self):
        self.ended()
        self.write()
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        authorwatch.poll()
        time.sleep(0.05)
        os.chmod(self.path, 0o600)
        with mock.patch.dict(origin.CHANGES_LOST, at=0.0):
            self.assertEqual([w["exe"] for w in sensors.authors_of(self.path)], ["/usr/bin/cp"])
        with mock.patch.dict(origin.CHANGES_LOST, at=time.time()):               # se perdieron avisos: no se sabe qué más pasó
            self.assertEqual(sensors.authors_of(self.path), [])

    def audited(self, pid=4000000, at=None):
        stamp = f"audit({time.time() if at is None else at:.3f}:77)"
        return [f'type=SYSCALL msg={stamp}: arch=c000003e syscall=257 success=yes exit=3 ppid=10 pid={pid} auid=1000 uid=0 euid=0 '
                f'ses=3 comm="cp" exe="/usr/bin/cp"', f'type=CWD msg={stamp}: cwd="/"',
                f'type=PATH msg={stamp}: item=1 name="{self.path}" inode={os.stat(self.path).st_ino} nametype=NORMAL']

    def test_a_change_seen_by_both_is_told_once(self):
        """Mientras auditd arranca o para, los dos ven el mismo cambio: queda el de auditd, llegue antes o después."""
        self.ended()
        for first in ("audit", "here"):
            self.book.clear()
            self.write()
            self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
            for one in (first, "here" if first == "audit" else "audit"):
                if one == "audit":
                    self.assertTrue(sensors._note_writer(self.audited()))
                else:
                    authorwatch.poll()
            self.assertEqual([(w["exe"], w["serial"]) for w in self.book[self.path]], [("/usr/bin/cp", 77)], first)
        self.write()                                                             # otro proceso, u otro momento: es otro cambio
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        self.assertTrue(sensors._note_writer(self.audited(pid=5)))
        self.assertTrue(sensors._note_writer(self.audited(at=time.time() - 30)))
        self.assertEqual(authorwatch.poll(), 0)                                  # ya estaba el 77 de hace un momento
        self.book.clear()                                                        # más de SAME_LATE_S: también si se lee tarde
        self.assertTrue(sensors._note_writer(self.audited(at=time.time() - authorwatch.SAME_LATE_S - 30)))
        self.take(an_event(authorwatch.FAN_CLOSE_WRITE, 4000000))
        authorwatch.poll()
        self.assertEqual(len(self.book[self.path]), 2)

    def test_what_could_not_start_is_tried_again(self):
        clock = [1000.0]
        with mock.patch.object(authorwatch, "auditd_leads", return_value=False), \
                mock.patch.object(authorwatch, "_targets", return_value=(frozenset(), (), [])), \
                mock.patch.object(authorwatch, "_libc", side_effect=OSError("no memory")) as asked, \
                mock.patch.object(authorwatch.time, "monotonic", lambda: clock[0]):
            for step, times in ((0, 1), (1, 1), (authorwatch.MARK_EVERY_S, 2)):
                clock[0] += step
                self.assertEqual(authorwatch.refresh(), "no memory")
                self.assertEqual(asked.call_count, times)

    def test_a_number_that_is_already_of_another(self):
        """Donde el núcleo no manda el pidfd se mira por número: el que lo tiene ahora pudo nacer después del cambio."""
        self.ended()
        self.write()
        now = {"boot": "b", "pid": "4000000", "exe": "/bin/ajeno", "comm": "ajeno", "ppid": "1", "uid": "7", "_start": 10**9,
               "_seen": ("/bin/ajeno", time.monotonic_ns()), "_by_number": True}
        authorwatch.note(self.path, now, False)
        w = self.told()
        self.assertEqual((w["exe"], w["uid"]), ("/usr/bin/cp", "0"))


class NewFolders(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top, self.marked = os.path.realpath(tmp.name), []
        p = mock.patch.dict(authorwatch._state, dirs={}, handles={}, trees=(self.top,), wanted=set(), marked_at=5.0)
        p.start()
        self.addCleanup(p.stop)
        for name, new in (("_mark", self.mark), ("_libc", lambda: None), ("_home_names", tuple)):
            p = mock.patch.object(authorwatch, name, new)
            p.start()
            self.addCleanup(p.stop)

    def mark(self, _libc, path):
        self.marked.append(path)
        authorwatch._state["dirs"][path] = ("k", 1)
        if path.count("/") - self.top.count("/") < 3:             # lo que alguien crea mientras se marca
            os.makedirs(os.path.join(path, "n"), exist_ok=True)
        return True

    def test_each_is_watched_before_looking_inside(self):
        os.makedirs(f"{self.top}/a/b")
        os.symlink("/", f"{self.top}/a/enlace")
        authorwatch._new_dir(f"{self.top}/a")
        self.assertEqual(sorted(self.marked), [f"{self.top}/a{x}" for x in ("", "/b", "/b/n", "/n", "/n/n")])
        self.assertEqual(authorwatch._state["marked_at"], 5.0)

    def test_too_many_are_left_to_the_next_round(self):
        for n in range(authorwatch.NEW_DIRS + 5):
            os.makedirs(f"{self.top}/a/{n}")
        authorwatch._new_dir(f"{self.top}/a")
        self.assertEqual((len(self.marked), authorwatch._state["marked_at"]), (authorwatch.NEW_DIRS, float("-inf")))

    def test_the_round_is_repeated_while_there_are_new_ones(self):
        for due in (True, False):
            authorwatch._mark_all(None, (set(), (self.top,), [self.top]))
            self.assertEqual(authorwatch._state["marked_at"] == float("-inf"), due)


class WhatDoctorSays(unittest.TestCase):
    def test_the_programs(self):
        self.assertEqual(doctor._origin_notes(None), ("", 0))
        on = dict.fromkeys(("exec", "fork", "listen", "files"), "on")
        self.assertEqual(doctor._origin_notes({**on, "closed": "kprobe"}), ("", 0))
        note, lost = doctor._origin_notes({**on, "exec": "no BTF", "files": "no BTF", "lost": 7})
        self.assertEqual((note.count("no BTF"), lost), (1, 7))
        self.assertIn("no symbols", doctor._origin_notes({**on, "dates": "no symbols"})[0])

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

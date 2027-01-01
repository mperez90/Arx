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

from arx.modules import attack, baseline, egressbook, exeid, flowwatch, netcover, netroles, provenance, rawsock  # noqa: E402

NOW, DAY = 1_790_000_000.0, 86400
PACKET = "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n"
RAW = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"


def raw(inode: int, proto: int, addr: str = "00000000") -> str:
    return f"  {proto}: {addr}:{proto:04X} {addr}:0000 07 00000000:00000000 00:00000000 00000000     0        0 {inode} 2 0000000000000000 0\n"


def stat(pid: int, parent: int, tty: int = 0) -> str:
    return f"{pid} (a) b) S {parent} {pid} {pid} {tty} -1 " + "0 " * 13 + "5000 0\n"


def owned(who: str, pid: int = 10) -> dict:
    return {"who": who, "label": who, "program": "python3", "pid": pid, "exe": "/usr/bin/python3", "path": "x", "born": 0.0, "alone": None}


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
        rawsock.table("self", self.proc, pings := {})
        self.assertEqual(pings, {602: "icmp 1", 701: "icmp 58"})

    def test_what_is_missing_or_not_understood(self):
        self.assertEqual(rawsock.table(77, self.proc), {})
        self.put("self", packet=PACKET + "a b\n" + packet(501), raw=RAW + "x y z\n" + "1: aa:zz\n")
        self.assertEqual(rawsock.table("self", self.proc), {501: "packet"})

    def test_whose_it_is(self):
        self.put(10, cgroup="0::/system.slice/web.service\n", comm="python3\n", stat=stat(10, 1))
        os.symlink("/usr/bin/python3.13 (deleted)", f"{self.proc}/10/exe")
        with mock.patch.object(netcover, "image_of", lambda what: None):
            got = rawsock._owner(10, self.proc)
        hz = os.sysconf("SC_CLK_TCK")
        self.assertEqual({k: got[k] for k in ("who", "program", "exe", "pid", "path", "born", "alone")},
                         {"who": "unit:web.service", "program": "python3", "exe": "/usr/bin/python3.13", "pid": 10,
                          "path": "system.slice/web.service", "born": 5000 / hz, "alone": None})
        self.assertIsNone(rawsock._owner(11, self.proc))
        self.assertFalse(rawsock._gone(got, self.proc))
        self.assertTrue(rawsock._gone({**got, "born": 1.0}, self.proc))              # el número es ahora de otro
        self.assertTrue(rawsock._gone({**got, "pid": 11}, self.proc))

    def test_who_was_left_alone(self):
        scope = "0::/user.slice/user-0.slice/session-4.scope\n"
        for pid, parent, tty, cgroup in ((20, 1, 0, "0::/system.slice/ssh.service\n"), (21, 20, 0, scope), (22, 21, 34816, scope), (23, 21, 0, scope),
                                         (24, 22, 34816, scope), (30, 1, 0, scope), (31, 30, 0, scope), (32, 1, 34816, scope), (33, 99, 0, scope)):
            self.put(pid, cgroup=cgroup, stat=stat(pid, parent, tty))
        path = scope[3:].strip().strip("/")
        self.assertEqual({p: rawsock._alone(p, path, self.proc) for p in (22, 23, 24, 30, 31, 32, 33, 40)},
                         {22: False, 23: False, 24: False,                     # con terminal, o por SSH sin ella: alguien está con ello
                          30: True, 31: True,                                  # quien lo lanzó se fue
                          32: False, 33: False, 40: False})


class Scan(Case):
    """`tables`: lo que da el núcleo; `owner`: {inodo: pid}; `at`: el reloj, un minuto por vuelta."""

    def setUp(self):
        super().setUp()
        self.tables, self.owner, self.asked, self.gone, self.at = {"self": {}}, {}, [], set(), 0.0
        self.who, self.alone = {}, set()
        for obj, name, fn in ((rawsock, "table", lambda pid="self", proc="/proc", pings=None: dict(self.tables.get(pid, {}))),
                              (flowwatch, "spaces", lambda within=90.0: {"net:[1]": 90}),
                              (flowwatch, "_owner_pids", lambda inodes: self.asked.append(set(inodes)) or {i: self.owner[i] for i in inodes if i in self.owner}),
                              (rawsock, "_owner", lambda pid, proc="/proc": owned(self.who.get(pid, f"unit:s{pid}.service"), pid=pid)),
                              (rawsock, "_gone", lambda of, proc="/proc": of["pid"] in self.gone),
                              (rawsock, "_alone", lambda pid, path, proc="/proc": pid in self.alone)):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def turn(self, minutes=1):
        for _ in range(minutes):
            rawsock.scan(self.at)
            self.at += 60

    def test_nobody_has_it(self):
        self.tables["self"] = {1: "packet"}
        self.turn(16)
        self.assertEqual((len(self.asked), rawsock._state["lost"][1][0]), (5, 5))        # al verlo, y al minuto, a los 3, 7 y 15
        self.turn(200)
        self.assertEqual(len(self.asked), 5 + 4)                                         # y después, cada vez con más espera, hasta una hora
        self.owner[1] = 7
        self.turn(61)
        self.assertEqual((rawsock._state["of"][1]["pid"], rawsock._state["lost"]), (7, {}))
        self.tables["self"] = {2: "packet"}
        self.turn()
        self.tables["self"] = {}
        self.turn()
        self.assertEqual((rawsock._state["of"], rawsock._state["lost"]), ({}, {}))

    def test_the_ones_that_ping_are_looked_at_too(self):
        def table(pid="self", proc="/proc", pings=None):
            pings.update({"self": {5: "icmp 1"}, 90: {6: "icmp 58"}}.get(pid, {}))
            return {}
        self.owner = {5: 50, 6: 60}
        with mock.patch.object(rawsock, "table", table), mock.patch.object(rawsock, "_read_filters") as read:
            self.turn()
        self.assertEqual((rawsock._state["now"], rawsock._state["pings"], set(rawsock._state["of"])), ({5: "icmp 1", 6: "icmp 58"}, {5: "icmp 1"}, {5, 6}))
        read.assert_called_once_with({5: "icmp 1", 6: "icmp 58"}, {5: None, 6: 90}, 0.0)
        self.assertEqual(rawsock.findings([], now=NOW), [])

    def test_who_opened_it_left_and_its_child_has_it(self):
        self.tables["self"], self.owner = {1: "packet"}, {1: 10}
        self.turn(2)
        self.gone, self.owner = {10}, {1: 11}
        self.turn()
        self.assertEqual((rawsock._state["of"][1]["pid"], self.asked), (11, [{1}, {1}]))

    def test_since_when_it_is_alone(self):
        self.tables["self"], self.owner = {1: "packet", 2: "packet"}, {1: 10, 2: 20}
        self.who[10], self.alone = "session:ana", {20}
        self.turn(2)
        self.assertIsNone(rawsock._state["of"][1]["alone"])
        self.alone = {10, 20}
        self.turn(3)
        self.assertEqual([rawsock._state["of"][i]["alone"] for i in (1, 2)], [120.0, None])     # de un servicio no se mira
        self.alone = set()
        self.turn()
        self.assertIsNone(rawsock._state["of"][1]["alone"])

    def test_only_what_was_not_there_is_looked_for(self):
        self.tables, self.owner = {"self": {1: "packet"}, 90: {2: "raw 6"}}, {1: 10, 2: 20, 3: 30}
        self.turn(2)
        self.assertEqual((self.asked, rawsock._state["now"]), ([{1, 2}], {1: "packet", 2: "raw 6"}))
        self.tables["self"] = {3: "packet"}
        self.turn(2)
        self.assertEqual(self.asked, [{1, 2}, {3}])
        self.assertEqual({i: o["who"] for i, o in rawsock._state["of"].items()}, {2: "unit:s20.service", 3: "unit:s30.service"})

    def test_there_is_a_top(self):
        self.tables["self"], self.owner = {i: "packet" for i in range(1, 6)}, {i: 10 for i in range(1, 6)}
        with mock.patch.object(rawsock, "KNOWN_MAX", 3):
            self.turn(59)
        self.assertEqual((len(rawsock._state["of"]), len(self.asked)), (3, 1))           # y no los busca cada minuto
        self.assertEqual({n for n, _next in rawsock._state["lost"].values()}, {0})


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

        q = mock.patch.object(rawsock, "_uptime", lambda: 1e6)
        q.start()
        self.addCleanup(q.stop)

    def there(self, *socks, **more):
        rawsock._state.update(now={i: k for i, (_w, k) in enumerate(socks)}, at=5000.0,
                              of={i: {**owned(w), "label": f"servicio {w[5:]}", **more} for i, (w, _k) in enumerate(socks)})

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

    def test_who_carries_the_network(self):
        its = ("systemd-networkd", "ifup@eth0", "keepalived", "ovs-vswitchd")
        self.there(*((f"unit:{n}.service", "packet") for n in its))
        asked = []
        for answer, told, learned in ((True, 0, []), (None, 0, []), (False, 4, [("raw_sockets", sorted(f"unit:{n}.service packet" for n in its))])):
            self.learned.clear()
            with mock.patch.object(netroles, "verified", lambda unit, pid, answer=answer: asked.append((unit, pid)) or answer):
                self.assertEqual(len(rawsock.findings([], now=NOW)), told, answer)
                self.assertEqual((rawsock.findings([], learning=True, now=NOW), self.learned), ([], learned))   # sin comprobar, tampoco se aprende
        self.assertIn(("ifup@eth0.service", 10), asked)

    def test_every_process_of_who_carries_the_network(self):
        self.there(*[("unit:keepalived.service", "packet")] * 3)
        for i, pid in enumerate((10, 11, 12)):
            rawsock._state["of"][i].update(pid=pid, program=f"p{pid}")
        for other, told in ((True, []), (None, []), (False, ["p12"])):
            with mock.patch.object(netroles, "verified", lambda unit, pid, other=other: {11: None if other is False else True, 12: other}.get(pid, True)):
                self.assertEqual([f["target"]["program"] for f in rawsock.findings([], now=NOW)], told)

    def test_what_cannot_be_checked_for_long(self):
        self.there(("unit:keepalived.service", "packet"))
        at = rawsock._state["at"]
        with mock.patch.object(netroles, "verified", lambda unit, pid: None):
            for more in (0, 60, rawsock.DOUBT_S - 1):
                rawsock._state["at"] = at + more
                self.assertEqual(rawsock.findings([], now=NOW), [])
            rawsock._state["at"] = at + rawsock.DOUBT_S
            (f,) = rawsock.findings([], now=NOW)
            self.assertEqual((f["sev"], f["item"], f["target"]["principal"]), ("low", "unit:keepalived.service unchecked", "unit:keepalived.service"))
            self.assertIn("no se pudo comprobar que python3 sea el programa de su paquete", f["detail"])
            self.assertEqual(rawsock.findings(["unit:keepalived.service unchecked"], now=NOW), [])
            self.assertEqual((rawsock.findings([], learning=True, now=NOW), self.learned), ([], []))
        with mock.patch.object(netroles, "verified", lambda unit, pid: True):
            self.assertEqual(rawsock.findings([], now=NOW), [])
        with mock.patch.object(netroles, "verified", lambda unit, pid: None):
            self.assertEqual(rawsock.findings([], now=NOW), [])                    # se supo entre medias: se empieza a contar otra vez
        with mock.patch.object(netroles, "verified", lambda unit, pid: False):       # y haber aceptado aquello no vale para esto
            self.assertEqual([f["sev"] for f in rawsock.findings(["unit:keepalived.service unchecked"], now=NOW)], ["med"])

    def test_a_session_while_somebody_is_there(self):
        for who in ("session:ana", "uid:root"):
            for alone, born, told in ((None, 1e6 - 60, 0), (5000.0 - rawsock.ALONE_S, 1e6 - 60, 1), (5001.0 - rawsock.ALONE_S, 1e6 - 60, 0),
                                      (None, 1e6 - rawsock.LONG_S, 1), (None, 1e6 - rawsock.LONG_S + 1, 0)):
                self.there((who, "packet"), alone=alone, born=born, exe="/usr/bin/x")
                got = rawsock.findings([], now=NOW)
                self.assertEqual([f["item"] for f in got], [f"{who} /usr/bin/x packet"] * told, (who, alone, born))
        self.there(("session:ana", "packet"), alone=0.0, exe="/usr/bin/x")
        self.assertEqual(rawsock.findings(["session:ana /usr/bin/x packet"], now=NOW), [])
        self.assertEqual(len(rawsock.findings(["session:ana /usr/bin/y packet"], now=NOW)), 1)     # aceptar un programa no vale para otro

    def test_what_a_session_left_is_not_usual_because_arx_has_just_come(self):
        egressbook.part("since")["rawsock"] = {"at": NOW - DAY}
        self.there(("session:ana", "packet"), ("unit:web.service", "packet"), alone=0.0)
        self.assertEqual([f["target"]["principal"] for f in rawsock.findings([], now=NOW)], ["session:ana"])
        self.assertEqual(self.learned, [("raw_sockets", ["unit:web.service packet"])])
        self.assertEqual(rawsock.findings([], learning=True, now=NOW), [])

    def test_the_one_nobody_has(self):
        rawsock._state.update(now={1: "packet", 2: "packet", 3: "raw 6"}, of={}, lost={1: (5, 0.0), 2: (4, 0.0), 3: (4, 0.0)}, at=5000.0)
        (f,) = rawsock.findings([], now=NOW)
        self.assertEqual((f["item"], f["sev"], f["kind"], f["target"]), ("nobody packet", "med", "raw_socket", {"sockets": ["packet"]}))
        self.assertIn("ningún proceso lo enseña como suyo", f["detail"])
        self.assertEqual(rawsock.findings(["nobody packet"], now=NOW), [])
        self.assertEqual((rawsock.findings([], learning=True, now=NOW), self.learned), ([], []))
        rawsock._state["lost"] = {1: (4, 0.0)}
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


class ByItsPackage(unittest.TestCase):
    """¿Es el servicio de red u hora del paquete, o solo se llama igual?"""

    def setUp(self):
        netroles.reset()
        self.addCleanup(netroles.reset)
        self.exe, self.frag, self.drops, self.sound, self.asked = "/usr/sbin/keepalived", "/lib/systemd/system/keepalived.service", [], True, []
        self.pkgs = {"/usr/sbin/keepalived": "keepalived", "/lib/systemd/system/keepalived.service": "keepalived", "/usr/bin/python3.13": "keepalived",
                     "/usr/sbin/dhclient": "isc-dhcp-client", "/usr/bin/tcpdump": "tcpdump"}
        for name, fn in (("available", lambda: True), ("_exe", lambda pid: self.exe), ("package_of", lambda p: self.pkgs.get(p)),
                         ("intact", lambda p, pkg: self.sound), ("source_package", lambda p: p), ("_risky_dropins", lambda d: d),
                         ("_unit_files", lambda unit: self.asked.append(unit) or (self.frag, self.drops))):
            p = mock.patch.object(provenance, name, fn)
            p.start()
            self.addCleanup(p.stop)
        self.its, self.runs, self.born, self.gen = exeid.SAME, (8, 1), 100.0, "1"
        for what, fn in (("pkgdb.generation", lambda: self.gen), ("exeid.of", lambda pid, path: self.its), ("procid.started_at", lambda pid: 50.0 if pid == os.getpid() else self.born),
                         ("fusefence.stat_proc_exe", lambda pid: mock.Mock(st_dev=self.runs[0], st_ino=self.runs[1]))):
            p = mock.patch(f"arx.modules.{what}", fn)
            p.start()
            self.addCleanup(p.stop)

    def ok(self, **more):
        netroles.reset()
        for k, v in more.items():
            setattr(self, k, v)
        return netroles.verified("keepalived.service", 10)

    def test_one_with_only_an_init_script(self):
        """isc-dhcp-server de Debian no trae unidad: systemd la escribe al arrancar a partir de /etc/init.d/isc-dhcp-server."""
        frag, script = "/run/systemd/generator.late/isc-dhcp-server.service", "/etc/init.d/isc-dhcp-server"
        self.pkgs.update({"/usr/sbin/dhcpd": "isc-dhcp-server", script: "isc-dhcp-server"})
        with mock.patch.object(provenance, "init_script", lambda f: script if f == frag else None):
            self.assertIs(self.ok(exe="/usr/sbin/dhcpd", frag=frag), True)
            self.pkgs[script] = "otro"
            self.assertIs(self.ok(), False)
            del self.pkgs[script]
            self.assertIs(self.ok(), False)
        self.pkgs[script] = "isc-dhcp-server"
        self.assertIs(self.ok(), False)                # una unidad de /run que no viene de un guion

    def test_the_one_of_the_package(self):
        self.assertIs(self.ok(), True)
        self.assertIs(netroles.verified("keepalived.service", 10), True)
        self.assertEqual(self.asked, ["keepalived.service"])                      # una vez, y se guarda
        for its, good in ((exeid.COPY, True), (exeid.UPDATED, False), (exeid.OTHER, False), (exeid.IMAGE, False), (None, None)):
            for exe in ("/usr/sbin/keepalived (deleted)", "/usr/sbin/keepalived"):
                self.assertIs(self.ok(exe=exe, its=its), good, (exe, its))          # lo que corre, no solo su ruta
        self.its = exeid.SAME
        self.assertIs(self.ok(sound=None), True)
        self.assertIs(self.ok(exe="/usr/sbin/dhclient"), True)                    # un ayudante conocido

    def test_only_its_name(self):
        for more in ({"exe": "/usr/bin/python3.13"}, {"exe": "/usr/bin/tcpdump"}, {"exe": "/opt/x"}, {"frag": "/etc/systemd/system/keepalived.service"},
                     {"frag": None}, {"drops": ["/etc/x.conf"]}, {"sound": False}):
            before = dict(exe=self.exe, frag=self.frag, drops=self.drops, sound=self.sound)
            self.assertIs(self.ok(**more), False, more)
            self.assertIs(self.ok(**before), True)

    def test_when_it_cannot_be_known(self):
        self.assertIsNone(self.ok(exe=None))
        self.exe = "/usr/sbin/keepalived"
        with mock.patch.object(provenance, "package_of", side_effect=provenance.NoAnswer("x")):
            self.assertIsNone(self.ok())
        self.assertIs(self.ok(), True)                                            # no se guardó el «no se sabe»
        self.assertIsNone(self.ok(its=None))
        self.its = exeid.SAME
        self.assertIs(netroles.verified("keepalived.service", 10), True)          # tampoco este
        with mock.patch.object(provenance, "available", lambda: False):
            self.assertIs(self.ok(frag=None), True)                               # sin base de paquetes, vale el nombre

    def test_the_one_of_before_an_update(self):
        there, gone = {"its": exeid.SAME, "exe": "/usr/sbin/keepalived", "gen": "1"}, {"its": exeid.UPDATED, "exe": "/usr/sbin/keepalived (deleted)", "gen": "2"}

        def look(pid=10, **now):
            for k, v in now.items():
                setattr(self, k, v)
            return netroles.verified("keepalived.service", pid)
        self.assertEqual([look(**there), look(**gone), look(11)], [True, True, False])     # el 11 empezó y se cambió entre dos miradas
        self.assertIs(look(12, born=50.0), True)                                          # ya estaba cuando llegó Arx
        self.assertIs(look(12, born=51.0), False)
        self.assertEqual([look(13, born=100.0, runs=(8, 3), sound=False, **there), look(13, sound=True, **gone)], [False, False])
        self.assertIs(look(10, runs=(8, 1)), True)
        self.assertIs(look(10, runs=(8, 4)), False)

    def test_there_is_room_for_who_is_running(self):
        with mock.patch.object(netroles, "KEPT_MAX", 3):
            for pid in (20, 21, 22):
                self.assertIs(netroles.verified("keepalived.service", pid), True)
            with mock.patch("arx.modules.procid.started_at", lambda pid: 100.0 if pid in (20, 23) else 7.0):
                self.assertIs(netroles.verified("keepalived.service", 23), True)
            self.assertEqual(sorted(s[0] for s in netroles._seen), [20, 23])

    def test_what_is_kept_is_of_that_process(self):
        self.assertIs(self.ok(), True)
        self.its = exeid.OTHER
        for name, value in (("born", 200.0), ("runs", (8, 2)), ("gen", "2"), ("exe", "/usr/sbin/keepalived (deleted)")):
            before = getattr(self, name)
            self.assertIs(netroles.verified("keepalived.service", 10), True)
            setattr(self, name, value)
            self.assertIs(netroles.verified("keepalived.service", 10), False, name)
            setattr(self, name, before)
        self.assertIs(netroles.verified("keepalived.service", 11), False)
        self.gen = None                                                            # el gestor acaba de escribir: no se guarda
        self.assertIs(netroles.verified("keepalived.service", 12), False)
        self.its = exeid.SAME
        self.assertIs(netroles.verified("keepalived.service", 12), True)
        self.assertIsNone(self.ok(born=None))

    def test_names(self):
        self.assertEqual([netroles.named(w, netroles.NETWORK) for w in ("unit:frr.service", "unit:ifup@eth0.service", "unit:frr2.service", "image:frr", "unit:web@frr.service")],
                         ["frr.service", "ifup@eth0.service", None, None, None])

    def test_every_process_of_the_service(self):
        with mock.patch("arx.modules.profile._cgroup_pids", lambda path: {"a": [1, 2], "b": [1, 3], "c": list(range(17))}.get(path, [])), \
                mock.patch.object(netroles, "verified", lambda unit, pid: pid != 3):
            self.assertEqual([netroles.all_verified("x", p) for p in ("a", "b", "c", "d", None)], [True, False, False, False, False])


if __name__ == "__main__":
    unittest.main()

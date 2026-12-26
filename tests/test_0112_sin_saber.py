"""0.1.2 · El gate: lo que no se llega a saber de una ejecución no se da por bueno. Impidiendo, se niega, se dice y cuenta como
las demás negaciones; observando, se apunta lo que se habría negado. Una apertura se permite siempre, y queda registrado
quién y qué.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, obstime  # noqa: E402
from arx.modules import containers, gate, gate_cli, vitals  # noqa: E402

LONG = OSError(errno.ENAMETOOLONG, "x")
NAMES = (os.fsdecode(b"x\xff\xfe"), "dos\nlineas", "n" * 255, "a (deleted)", "%s{x}|;$(y)", "-rf", " ")
WEB = "system.slice/web.service"


def stat_line(pid, comm):
    return f"{pid} ({comm}) S 1 " + " ".join(["0"] * 17) + " 555 0"


class Base(unittest.TestCase):
    """El grupo es una tubería; /proc, un diccionario."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = {k: os.path.join(self.tmp, k) for k in ("ARX_CONFIG_DIR", "ARX_STATE_DIR", "ARX_LOG_DIR")}
        for d in env.values():
            os.makedirs(d)
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        vitals.reset()
        self.addCleanup(vitals.reset)
        self.proc, self.exe, self.path, self.here = {}, {}, "/dev/shm/x", True
        self.patch(_read=lambda path, limit=8192: self.proc.get(path, ""), _fd_path=self.fd_path,
                   _start_of=lambda pid: 555, _gone=lambda pid: not self.here, _exe_of=self.exe.get,
                   _owner_of=lambda pid: None)
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="prevent")
        self.g.policy = gate.Policy({}, admins={1000})
        self.read_end, self.g.fd = os.pipe()
        for fd in (self.read_end, self.g.fd):
            self.addCleanup(os.close, fd)
        self.f = os.path.join(self.tmp, "x")
        with open(self.f, "wb") as f:
            f.write(b"\x7fELF" + bytes(100))
        self.efd = os.open(self.f, os.O_RDONLY)
        self.addCleanup(os.close, self.efd)
        self.g.zones = {os.fstat(self.efd).st_dev: {"kind": "tmpfs", "name": "/dev/shm", "dev": os.fstat(self.efd).st_dev}}

    def patch(self, **names):
        for name, new in names.items():
            p = mock.patch.object(gate, name, new)
            p.start()
            self.addCleanup(p.stop)

    def fd_path(self, _efd):
        if isinstance(self.path, OSError):
            raise self.path
        return self.path

    def service(self, pid, cg=WEB, comm="web", exe="/usr/bin/web"):
        self.proc[f"/proc/{pid}/cgroup"] = f"0::/{cg}\n"
        self.proc[f"/proc/{pid}/stat"] = stat_line(pid, comm)
        self.exe[pid] = exe

    def session(self, pid, uid):
        self.service(pid, f"user.slice/user-{uid}.slice/session-3.scope", "sh", "/bin/sh")
        self.proc[f"/proc/{pid}/status"] = f"Name:\tsh\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"

    def answers(self):
        os.set_blocking(self.read_end, False)
        try:
            data = os.read(self.read_end, 1 << 16)
        except BlockingIOError:
            return []
        return [struct.unpack_from("=iI", data, i)[1] == gate.FAN_ALLOW for i in range(0, len(data), 8)]

    def run_one(self, pid=7):
        self.g.handle(self.efd, pid)
        got = self.answers()
        self.assertEqual(len(got), 1)
        rows = [r for r in self.g.queue if r["action"] not in ("session_exec", "learned", "pending")]   # lo de la semana lo apunta otro hilo
        self.g.queue.clear()
        return got[0], (rows.pop() if rows else None)

    def events(self, *evs):
        """Una vuelta del bucle con esos eventos (máscara, pid), cada uno con su descriptor."""
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        os.write(w, b"x")
        fds = [os.open(self.f, os.O_RDONLY) for _ in evs]
        out = []
        self.g.fd, self.g.wake_fd, self.g.dirwatch_fd, self.g.bait_fd = r, -1, -1, -1
        real = self.g._respond
        with mock.patch.object(gate.os, "write", lambda fd, data: out.append(gate._RESPONSE.unpack(data)) or len(data)), \
                mock.patch.object(gate, "parse", lambda data: [(m, fd, pid) for fd, (m, pid) in zip(fds, evs)]):
            self.g._respond = real
            self.g.loop_once()
        self.assertEqual([efd for efd, _ in out], fds)       # a cada uno, una vez y en su orden
        return [a == gate.FAN_ALLOW for _, a in out]


class SlowReads:
    @contextlib.contextmanager
    def slow(self):
        """Cada lectura da un byte, y con la primera ya se pasó el plazo."""
        real, self.reads = os.pread, []
        with mock.patch.object(gate, "HASH_S", -1.0), \
                mock.patch.object(gate.os, "pread", lambda fd, n, off: self.reads.append(off) or real(fd, 1, off)):
            yield


class WhatIsNotKnownDoesNotRun(SlowReads, Base):
    def check(self, what, pid=7, path=None):
        """Impidiendo se niega; observando corre, y se dice que se habría negado."""
        for mode, action, runs in (("prevent", "denied", False), ("observe", "would_deny", True)):
            self.g.mode = mode
            before = self.g.counts["unknown"], self.g.counts[action]
            allowed, row = self.run_one(pid)
            self.assertEqual((allowed, row["action"], row["who"]["rule"], row["why"]),
                             (runs, action, "unknown", f"Arx no pudo decidir sobre ello ({what})"))
            self.assertEqual((self.g.counts["unknown"], self.g.counts[action]), (before[0] + 1, before[1] + 1))
            if path:
                self.assertRegex(row["path"], path)
        return row

    def test_a_path_that_does_not_fit_in_a_read(self):
        self.service(7)
        self.path = LONG
        row = self.check("OSError ENAMETOOLONG", path=r"^inode:\d+:\d+:%d$" % os.stat(self.f).st_ino)
        self.assertEqual((row["who"]["unit"], row["pid"]), ("web.service", 7))

    def test_who_it_is(self):
        self.check("cgroup", path="^/dev/shm/x$")

    def test_the_account_of_a_session(self):
        self.session(7, 1001)
        self.proc["/proc/7/status"] = ""
        self.check("uid")

    def test_the_digest_when_one_is_wanted(self):
        self.session(7, 1000)            # quien administra: solo lo pararía un fichero maligno
        self.assertTrue(self.run_one()[0])
        self.g.policy.deny_sha256 = {"0" * 64}
        self.assertTrue(self.run_one()[0])
        self.g.policy._hashes.clear()
        with mock.patch.object(gate.os, "pread", side_effect=OSError(errno.EIO, "x")):
            self.check("hash")
        with self.assertRaises(gate.Unknown):
            self.g.policy.sha256(1 << 30)            # ni se puede mirar
        with self.slow():
            self.check("hash")           # el fichero no se acaba de leer en su plazo

    def test_only_when_the_digest_makes_a_difference(self):
        self.g.policy.deny_sha256 = {"0" * 64}
        self.service(7)
        with self.slow():
            allowed, row = self.run_one()                      # se niega por donde está: la huella no hace falta
            self.assertEqual((allowed, row["who"]["rule"], row["action"]), (False, "unread", "denied"))
            self.assertIn("sitio escribible", row["why"])
            self.assertEqual(self.reads, [0])                  # y se intentó una vez
            for rule in ({"unit": "web.service", "path": self.path}, {"path": self.path}):
                self.g.policy.allow = [rule]                   # lo que permitiste corre
                self.assertEqual(self.run_one(), (True, None))
            self.session(9, 1001)
            self.g.policy.allow = [{"uid": 1001, "path": self.path}]
            self.assertEqual(self.run_one(9), (True, None))
            self.g.policy.allow = []
            self.g.policy.learned = {(WEB, gate.shape(self.path))}
            self.assertEqual(self.run_one(), (True, None))
            self.g.policy.learned = set()
            self.g.apart = gate.Apart({"week": obstime.mark(0), "done": 0})
            self.service(7, "web.slice/app.service")           # en su primera semana correría: ahí sí hace falta
            self.assertFalse(self.run_one()[0])
        self.assertFalse(self.g.counts["unknown"])

    def test_a_rule_by_digest_needs_it(self):
        self.service(7)
        digest = gate.hashlib.sha256(b"\x7fELF" + bytes(100)).hexdigest()
        rule = {"unit": "web.service", "sha256": digest}
        self.g.policy.allow = [rule]
        with self.slow():
            self.check("hash")
            self.g.policy.deny_sha256 = {"0" * 64}             # y para las dos cosas se lee una vez
            self.reads.clear()
            self.assertEqual((self.run_one()[1]["who"]["rule"], self.reads), ("unknown", [0]))
            self.g.policy.deny_sha256 = set()
            self.g.policy.allow = [rule, {"path": self.path}]  # lo permite otra que no la necesita
            self.assertEqual(self.run_one(), (True, None))
            self.g.policy.allow = [{**rule, "path": "/otro"}]  # no es de este fichero: ni se lee
            self.reads.clear()
            self.assertEqual((self.run_one()[1]["who"].get("rule"), self.reads), (None, []))
        self.g.policy.allow = [rule]
        self.assertEqual(self.run_one(), (True, None))

    def test_the_next_time_it_goes_on_where_it_was(self):
        os.utime(self.f)
        st = os.fstat(self.efd)
        later = st.st_ctime_ns + 10 * gate.statsig.RACY_NS
        with mock.patch.object(gate.statsig, "_clock", lambda: later), self.slow():
            for i in range(103):
                with self.assertRaises(gate.Unknown):
                    self.g.policy.sha256(self.efd)
            self.assertEqual(self.g.policy.sha256(self.efd), gate.hashlib.sha256(b"\x7fELF" + bytes(100)).hexdigest())
            self.assertEqual((self.reads, len(self.g.policy._halfway)), (list(range(104)), 0))
            self.reads.clear()
            self.assertTrue(self.g.policy.sha256(self.efd))
            self.assertEqual(self.reads, [])
        self.g.policy._hashes.clear()
        with mock.patch.object(gate.statsig, "_clock", lambda: st.st_ctime_ns), self.slow():      # recién cambiado: de cero
            for _ in range(2):
                self.assertRaises(gate.Unknown, self.g.policy.sha256, self.efd)
            self.assertEqual((self.reads, len(self.g.policy._halfway)), ([0, 0], 0))

    def test_not_if_it_changed_and_not_without_end(self):
        clock = [0]
        with mock.patch.object(gate.statsig, "_clock", lambda: clock[0]), mock.patch.object(gate, "HALFWAY_MAX", 2), self.slow():
            for i in range(4):
                with open(self.f, "ab") as f:
                    f.write(b"x")
                clock[0] = os.fstat(self.efd).st_ctime_ns + 10 * gate.statsig.RACY_NS
                self.assertRaises(gate.Unknown, self.g.policy.sha256, self.efd)
            self.assertEqual((self.reads, len(self.g.policy._halfway)), ([0] * 4, 2))

    def test_the_digest_of_a_file_that_is_read_in_time(self):
        with mock.patch.object(gate, "HASH_S", -1.0):      # de una sola lectura: ya se sabe
            self.assertEqual(self.g.policy.sha256(self.efd), gate.hashlib.sha256(b"\x7fELF" + bytes(100)).hexdigest())
        self.g.policy._hashes.clear()
        with mock.patch.object(gate, "HASH_MAX_BYTES", 10):
            self.assertIsNone(self.g.policy.sha256(self.efd))

    def test_any_other_error(self):
        self.service(7)
        with mock.patch.object(gate, "decide", side_effect=UnicodeEncodeError("utf-8", "x", 0, 1, "y")):
            self.check("UnicodeEncodeError")
        with mock.patch.object(gate, "who", side_effect=RuntimeError("x")):
            row = self.check("RuntimeError")
        self.assertEqual(row["who"], {"kind": "unknown", "cgroup": "", "group": "web.service", "rule": "unknown"})

    def test_nor_in_the_first_week_of_a_service_of_another_slice(self):
        self.service(7, "web.slice/app.service")
        self.g.apart = gate.Apart({"week": obstime.mark(0), "done": 0})
        self.g._settle_soon = self.g.settle                   # sin su hilo: su nota entra en la cola aquí, no en medio de lo de después
        self.patch(only_root_put=lambda path, ident=None: False)
        self.assertTrue(self.run_one()[0])                    # en su semana, lo que se sabe corre
        with mock.patch.object(gate, "decide", side_effect=RuntimeError("x")):
            self.check("RuntimeError")

    def test_who_is_not_there_any_more_is_not_news(self):
        self.here = False
        self.g.handle(self.efd, 7)
        self.assertEqual((self.answers(), list(self.g.queue), self.g.counts["gone"], self.g.pending_since),
                         ([False], [], 1, 0.0))
        self.assertFalse(self.g.denies)

    def test_what_is_denied_late_is_denied(self):
        self.service(7)
        with mock.patch.object(gate, "DECIDE_BUDGET_S", -1.0):
            allowed, row = self.run_one()
        self.assertEqual((allowed, row["action"], self.g.counts["late"]), (False, "denied", 1))

    def test_out_of_what_this_system_sees(self):
        self.assertEqual(gate.who(0), {"kind": "other", "cgroup": ""})
        self.assertTrue(self.run_one(0)[0])


class Gone(unittest.TestCase):
    def test_only_what_is_not_there(self):
        for err, gone in ((FileNotFoundError(), True), (ProcessLookupError(), True), (OSError(errno.EMFILE, "x"), False),
                          (None, False)):
            with mock.patch.object(gate.os, "stat", side_effect=err):
                self.assertEqual((gate._gone(7), gate._gone(0)), (gone, False), err)


class OddNames(Base):
    """Un nombre, una línea de órdenes o un intérprete raros no impiden decidir, ni decirlo."""

    def test_the_same_decision_as_with_any_other(self):
        for name in NAMES:
            with self.subTest(repr(name)):
                self.service(7, comm=name[:15], exe=f"/opt/{name}")
                self.session(8, 1000)
                self.session(9, 1001)
                self.path = f"/tmp/{name}/{name}"
                for pid, want in ((7, False), (8, True), (9, False)):
                    self.g.denies.clear()
                    allowed, row = self.run_one(pid)
                    self.assertEqual(allowed, want)
                    if not want:
                        self.assertNotIn("rule", row["who"])
                        self.assertEqual(row["path"], self.path)
                self.assertFalse(self.g.counts["unknown"])
                self.g.policy.learned = {(WEB, gate.shape(self.path))}
                self.assertTrue(self.run_one(7)[0])
                self.g.policy.learned = set()
                self.g.policy.allow = [{"unit": "web.service", "path": f"/tmp/*/{name}"}]
                self.assertTrue(self.run_one(7)[0])
                self.g.policy.allow = []

    def test_and_it_can_be_said(self):
        self.service(7)
        for name in NAMES:
            self.path = f"/tmp/{name}"
            self.g.denies.clear()
            self.g.handle(self.efd, 7)
        self.path = LONG
        self.g.handle(self.efd, 7)
        gate._append_events(list(self.g.queue))
        rows = gate.read_events()
        self.assertEqual([r["path"] for r in rows[:-1]], [f"/tmp/{n}" for n in NAMES])
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
        told = gate.findings(rows)
        because = "bloqueado antes de ejecutarse, porque Arx no pudo decidir sobre ello: web.service"
        self.assertEqual([f["detail"].startswith(because) for f in told], [False] * len(NAMES) + [True])
        for f in told:
            self.assertTrue(f["detail"].isprintable(), f["detail"])
            print(f["detail"], f["why"], f["fp_key"].isascii() or "", file=out)
        with contextlib.redirect_stdout(out):
            gate_cli.run(types.SimpleNamespace(gate_cmd="log", n=50))
        out.flush()
        self.assertIn("denied", out.buffer.getvalue().decode())


class ItCountsLikeTheOthers(Base):
    def broken(self, cg, uid=None, n=1, path="/tmp/t"):
        with mock.patch.object(gate, "who", side_effect=RuntimeError("x")):
            for i in range(n):
                self.proc["/proc/7/cgroup"] = f"0::/{cg}\n" if cg else ""
                self.path = f"{path}{i}"
                self.assertEqual(self.g.mode, "prevent")
                self.g.handle(self.efd, 7)

    def test_a_failure_of_everything_keeps_preventing(self):
        for i in range(4):
            self.broken(f"system.slice/s{i}.service", n=gate.AVALANCHE)
        self.assertEqual((self.g.mode, {r["action"] for r in self.g.queue}), ("prevent", {"denied"}))
        self.assertFalse(any(self.answers()))

    def owner(self, uid):
        self.proc["/proc/7/status"] = f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"

    def test_a_service_is_the_same_known_or_not(self):
        self.service(7)
        self.owner(0)
        self.broken(WEB, n=gate.AVALANCHE)
        self.assertNotIn("storm", self.g.queue[-1])
        self.path = "/tmp/otro"
        self.g.handle(self.efd, 7)
        self.assertEqual({k[0] for _, k in self.g.denies}, {("unit", "web.service")})
        self.assertEqual(self.g.queue[-1]["storm"], "unit:web.service")      # y pasado el tope, se dice junto

    def test_an_account_is_the_same_in_all_its_sessions(self):
        for i in range(gate.AVALANCHE):
            self.broken(f"user.slice/user-1001.slice/session-{i}.scope", path=f"/tmp/{i}-")
        self.session(7, 1001)
        self.path = "/tmp/otro"
        self.g.handle(self.efd, 7)
        self.assertEqual({k[0] for _, k in self.g.denies}, {("user", 1001)})
        self.assertEqual((self.g.mode, self.g.queue[-1]["storm"]), ("prevent", "accounts"))

    def test_without_a_cgroup_by_its_account(self):
        with mock.patch.object(gate, "_owner_of", lambda pid: 33):
            self.broken("")
        self.assertEqual(self.g.queue[-1]["who"], {"kind": "unknown", "cgroup": "", "uid": 33, "rule": "unknown"})

    def test_it_is_not_a_habit_to_allow(self):
        self.broken("system.slice/web.service")
        self.service(7)
        self.path = "/tmp/costumbre"
        self.g.handle(self.efd, 7)
        gate._append_events(list(self.g.queue))
        self.assertEqual(list(gate_cli._observed_habits()), [(WEB, "/tmp/costumbre")])


class ItSaysWhatFailedAndWhatToDo(Base):
    TODO = " · mientras dure, sigue bloqueado; si tiene que correr entretanto: sudo arx gate observe"

    def row(self, path, rule="unknown", why="Arx no pudo decidir sobre ello (cgroup)", **more):
        return {"at": 1.0, "action": "denied", "path": path, "pid": 7, "why": why,
                "who": {"kind": "unknown", "cgroup": "", "group": "web.service", **({"rule": rule} if rule else {})}, **more}

    def test_one_by_one(self):
        known = self.row("/tmp/b", rule=None, why="un sitio escribible")
        self.assertEqual([f["why"] for f in gate.findings([self.row("/tmp/a"), known])],
                         ["Arx no pudo decidir sobre ello (cgroup)" + self.TODO, "un sitio escribible"])

    def test_and_together(self):
        rows = [self.row(f"/tmp/{i}", storm="?") for i in range(3)] + [self.row("/tmp/x", rule=None, why="otra", storm="?")]
        why, = (f["why"] for f in gate.findings(rows))
        self.assertTrue(why.endswith("a observar · Arx no pudo decidir sobre ello (cgroup)" + self.TODO), why)
        why, = (f["why"] for f in gate.findings(rows[3:]))
        self.assertTrue(why.endswith("a observar"), why)


class AHealthyServiceAndASlowGate(SlowReads, Base):
    """Un servicio que hace lo de siempre arranca aunque el gate vaya lento: ni se niega, ni cuenta, ni se avisa."""

    def starts(self):
        self.assertEqual(self.run_one(), (True, None))
        self.assertEqual((len(self.g.denies), self.g.counts["denied"], self.g.counts["unknown"], self.g.mode),
                         (0, 0, 0, "prevent"))

    def test_what_it_always_does(self):
        self.service(7)
        for name, how in (("learned", {(WEB, gate.shape(self.path))}), ("allow", [{"unit": "web.service", "path": self.path}])):
            clock, real = [0.0], gate.who

            def late(pid):
                clock[0] += gate.STALL_S - 0.01
                return real(pid)
            with self.subTest(name), mock.patch.object(self.g.policy, name, how):
                with mock.patch.object(gate, "who", late), mock.patch.object(gate.time, "monotonic", lambda: clock[0]):
                    before = self.g.counts["late"]
                    self.starts()
                self.assertEqual(self.g.counts["late"], before + 1)
                self.g.policy.deny_sha256 = {"0" * 64}       # y con su fichero a medio leer
                with self.slow():
                    self.starts()
                self.assertEqual(self.reads, [0])

    def test_in_the_first_week_of_its_slice(self):
        self.service(7, "web.slice/app.service")
        self.g.apart = gate.Apart({"week": obstime.mark(0), "done": 0})
        with mock.patch.object(gate, "DECIDE_BUDGET_S", -1.0):
            self.assertTrue(self.run_one()[0])
        self.assertEqual((self.g.counts["late"], self.g.counts["denied"]), (1, 0))


class AServiceTheGuardSaysIsBroken(SlowReads, Base):
    """Lo que ya corre por ser de un servicio roto (gatebreak): lo que no se supo decidir, solo con su huella sabida."""

    def setUp(self):
        super().setUp()
        self.service(7)
        self.proc["/proc/7/status"] = "Name:\tweb\nUid:\t0\t0\t0\t0\n"
        own = os.fstat(self.efd)
        p = mock.patch.object(gate.os, "fstat", lambda fd: os.stat_result((*own[:4], 0, *own[5:10]), {
            "st_atime_ns": own.st_atime_ns, "st_mtime_ns": own.st_mtime_ns, "st_ctime_ns": own.st_ctime_ns}))
        p.start()
        self.addCleanup(p.stop)
        self.g.breaks = mock.Mock(lets=lambda unit, uid, owner: (unit, uid, owner) == (WEB, 0, 0))

    def undecided(self):
        with mock.patch.object(gate, "_decide_place", side_effect=RuntimeError("x")):
            return self.run_one()

    def test_it_runs_and_is_said(self):
        allowed, row = self.undecided()
        self.assertEqual((allowed, row["action"], row["watched"], row["who"]["rule"]), (True, "would_deny", True, "unknown"))
        self.assertFalse(self.g.denies)
        with mock.patch.object(gate.Policy, "sha256", side_effect=AssertionError("sin lista, no se lee")):
            self.assertTrue(self.undecided()[0])

    def test_its_next_start_goes_on_reading_where_it_was(self):
        self.g.policy.deny_sha256 = {"0" * 64}
        later = os.stat(self.f).st_ctime_ns + 10 * gate.statsig.RACY_NS
        with mock.patch.object(gate.statsig, "_clock", lambda: later), self.slow():
            starts = [self.run_one()[0] for _ in range(105)]
        self.assertEqual((starts.index(True), all(starts[103:]), self.reads), (103, True, list(range(104))))

    def test_not_a_known_malicious_file(self):
        self.g.policy.deny_sha256 = {self.g.policy.sha256(self.efd)}
        with mock.patch.object(gate, "decide", side_effect=RuntimeError("x")):
            allowed, row = self.run_one()
        self.assertEqual((allowed, row["action"]), (False, "denied"))
        self.g.policy.deny_sha256 = {"0" * 64}
        self.assertTrue(self.undecided()[0])

    def test_nor_one_that_cannot_be_read(self):
        self.g.policy.deny_sha256 = {"0" * 64}
        with mock.patch.object(gate.os, "pread", side_effect=OSError(errno.EIO, "x")):
            self.assertEqual([self.undecided()[0], self.run_one()[0]], [False, False])

    def test_the_time_it_has_is_what_was_left(self):
        ends = []
        self.g.policy.deny_sha256 = {"0" * 64}
        with mock.patch.object(gate.Policy, "sha256", lambda s, fd, end=None: ends.append(end) or "1" * 64), \
                mock.patch.object(gate.time, "monotonic", lambda: 50.0):
            self.assertTrue(self.undecided()[0])
        self.assertEqual(ends, [None, 50.0 + gate.HASH_S])

    def test_nor_someone_else(self):
        self.proc["/proc/7/status"] = "Name:\tweb\nUid:\t33\t33\t33\t33\n"
        self.assertFalse(self.undecided()[0])
        self.session(7, 1001)
        self.g.breaks = mock.Mock(lets=lambda *a: True)
        self.assertFalse(self.run_one()[0])


class AnEventThatCouldNotBeHandled(Base):
    """Lo que falla fuera de la decisión: se contesta igual, una vez, y queda dicho quién y qué."""

    def broken(self, name, before=None):
        def boom(*a, **k):
            if before:
                before(*a, **k)
            raise RuntimeError("x")
        return mock.patch.object(self.g, name, boom)

    def test_an_exec_is_denied_and_the_next_ones_are_handled(self):
        self.service(7)
        with self.broken("handle"):
            self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7), (gate.FAN_OPEN_EXEC_PERM, 7)), [False, False])
        keys = ("action", "event", "path", "exe", "start", "why")
        self.assertEqual([(*(r[k] for k in keys), r["who"]["unit"]) for r in self.g.queue],
                         [("denied", "exec", "/dev/shm/x", "/usr/bin/web", 555,
                           "Arx no pudo decidir sobre ello (RuntimeError)", "web.service")] * 2)
        self.assertEqual((self.g.counts["errors"], self.g.counts["denied"]), (2, 2))
        self.assertEqual(len(self.g.denies), 1)      # la misma costumbre, dos veces
        self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7)), [False])      # y el siguiente se decide

    def test_it_counts_and_stays_in_the_log_whatever_happens_to_the_count(self):
        self.service(7)
        with self.broken("handle"), mock.patch.object(gate, "AVALANCHE", 0):
            self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7)), [False])
            self.assertEqual(self.g.queue[-1]["storm"], "?")       # ni quién es se sabe
            with self.broken("_tally"):
                self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7)), [False])
        self.assertEqual([r["action"] for r in self.g.queue], ["denied"] * 2)

    def test_observing_it_is_allowed(self):
        self.service(7)
        self.g.mode = "observe"
        with self.broken("handle"):
            self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7)), [True])
        self.assertEqual((self.g.queue[-1]["action"], len(self.g.denies)), ("would_deny", 0))

    def test_what_was_already_answered_is_said_as_it_was(self):
        self.service(7)
        for allow, action in ((False, "denied"), (True, "untreated")):
            with self.broken("handle", lambda efd, pid, allow=allow: self.g._respond(efd, allow)):
                self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7)), [allow])
            self.assertEqual(self.g.queue[-1]["action"], action)

    def test_an_open_is_allowed_and_told(self):
        self.service(7)
        self.path = "/etc/shadow"
        with self.broken("handle_file"):
            self.assertEqual(self.events((gate.FAN_OPEN_PERM, 7)), [True])
        row = self.g.queue[-1]
        self.assertEqual((row["action"], row["event"], row["path"], row["exe"]), ("untreated", "open", "/etc/shadow",
                                                                                 "/usr/bin/web"))
        found, = gate.findings([row])
        self.assertEqual((found["kind"], found["sev"]), ("gate_unknown", "med"))
        self.assertEqual(found["detail"],
                         "web.service abrió /etc/shadow con /usr/bin/web, y Arx no pudo leer del todo quién era")
        self.assertEqual(gate.findings([{**row, "event": "exec"}]), [])

    def test_a_write_waits_for_nobody(self):
        self.service(7)
        self.g._untreated(self.efd, 7, gate.FAN_CLOSE_WRITE, RuntimeError("x"))
        self.assertEqual((self.answers(), self.g.queue[-1]["event"]), ([], "write"))

    def test_nobody_is_left_waiting_when_there_is_nothing_to_tell(self):
        self.here = False
        with self.broken("handle"):
            self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7)), [False])
        self.assertEqual((list(self.g.queue), self.g.counts["gone"]), ([], 1))
        self.here = True
        with self.broken("handle"), mock.patch.object(self.g, "_seen", side_effect=RuntimeError("x")):
            self.assertEqual(self.events((gate.FAN_OPEN_EXEC_PERM, 7), (gate.FAN_OPEN_PERM, 7)), [False, True])


class WhoOpensASensitiveFile(Base):
    def open_it(self, pid=7):
        self.path = "/etc/shadow"
        self.g.handle_file(self.efd, pid)
        self.assertEqual(self.answers(), [True])

    def test_a_service_is_always_told(self):
        self.service(7, exe=None)
        self.proc["/proc/7/stat"] = ""
        self.open_it()
        rec = self.g.files.pop()
        self.assertEqual((rec["unit"], rec["file"], rec["exe"], rec["start"], rec["uid"], rec["parent_exe"]),
                         (WEB, "/etc/shadow", "?", None, None, ""))

    def test_its_parent_too(self):
        self.service(7)
        self.service(1, exe="/sbin/init")
        self.open_it()
        self.assertEqual((self.g.files[-1]["parent_exe"], self.g.files[-1]["start"]), ("/sbin/init", 555))

    def test_without_a_cgroup_it_is_told_with_what_there_is(self):
        self.exe[7] = "/opt/x"
        self.open_it()
        self.assertFalse(self.g.files)
        row = self.g.queue.pop()
        self.assertEqual((row["action"], row["path"], row["exe"], row["pid"], row["why"]),
                         ("untreated", "/etc/shadow", "/opt/x", 7, "Arx no pudo decidir sobre ello (cgroup)"))
        self.assertEqual((self.g.counts["errors"], self.g.pending_since), (1, 0.0))
        self.here = False                                      # se fue mientras se miraba
        self.open_it()
        self.assertFalse(self.g.queue)

    def test_told_as_it_was_while_it_waited(self):
        when = []
        with mock.patch.object(self.g, "_respond", lambda *a: when.append("contesta")), \
                mock.patch.object(gate, "_who_anyhow", lambda pid: when.append("mira") or {"kind": "unknown", "cgroup": ""}):
            self.g.handle_file(self.efd, 7)
            self.g.answered = None
            self.g._untreated(self.efd, 7, gate.FAN_OPEN_EXEC_PERM, RuntimeError("x"))
        self.assertEqual(when, ["mira", "contesta"] * 2)

    def test_a_session_is_not_news(self):
        self.session(7, 1001)
        self.open_it()
        self.assertFalse(self.g.files or self.g.queue)


class ABait(Base):
    def setUp(self):
        super().setUp()
        self.service(7)
        self.halted, self.released = [], []
        self.patch(_bait_tampered=lambda efd, pid: None, _arx_proc=lambda pid, cg: None)
        self.g._halt = lambda pid, birth=None: self.halted.append(pid) or True
        self.g._unhalt = self.released.append
        self.g.observing = lambda: False

    def bait(self):
        self.g.handle_canary(self.efd, 7)
        got = self.answers()
        self.assertEqual(len(got), 1)
        return got[0], self.g.queue.pop()

    def test_an_error_stops_nobody_and_is_told(self):
        with mock.patch.object(gate, "open_intent", side_effect=RuntimeError("x")):
            allowed, row = self.bait()
        self.assertEqual((allowed, row["action"], row["intent"], row["stopped"], row["pid"], row["exe"], row["path"]),
                         (True, "bait", "unknown", False, 7, "/usr/bin/web", "/dev/shm/x"))
        self.assertEqual((self.halted, self.g.counts["errors"]), ([], 1))

    def test_what_was_known_before_the_error_still_counts(self):
        with mock.patch.object(gate, "open_intent", lambda pid: "write"), \
                mock.patch.object(gate, "_start_of", side_effect=[RuntimeError("x"), 555]):
            allowed, row = self.bait()
        self.assertEqual((allowed, row["intent"], row["stopped"], row["start"], self.halted), (False, "write", True, 555, [7]))

    def test_a_path_that_does_not_fit_changes_nothing(self):
        self.path = LONG
        self.g.bait_fd = 5
        self.g.libc = types.SimpleNamespace(fanotify_mark=mock.Mock(side_effect=AssertionError))
        for intent, want in (("write", False), ("read", True)):
            with mock.patch.object(gate, "open_intent", lambda pid, intent=intent: intent):
                allowed, row = self.bait()
            self.assertEqual((allowed, row["intent"]), (want, intent))
            self.assertRegex(row["path"], "^inode:")
        self.assertFalse(self.g.counts["errors"] or self.g.readers)


class TheLayerOfAContainer(Base):
    """Una imagen inmutable: corre lo que venía en ella."""

    def setUp(self):
        super().setUp()
        self.upper = os.path.join(self.tmp, "upper")
        os.makedirs(os.path.join(self.upper, "opt"))
        with open(os.path.join(self.upper, "opt", "x"), "w") as f:
            f.write("x")
        self.service(7, "system.slice/docker-" + "a" * 64 + ".scope")
        self.zone = {"kind": "container", "merged": "/", "upper": self.upper, "image": "sha256:img"}
        self.g.zones = {os.fstat(self.efd).st_dev: self.zone}

    def runs(self, path):
        self.path = path
        return self.run_one()

    def test_by_its_place_in_the_container(self):
        for merged in ("/", "/var/lib/x/merged"):
            self.zone["merged"] = merged
            top = merged.rstrip("/")
            allowed, row = self.runs(top + "/opt/x")
            self.assertEqual((allowed, row["who"]["kind"], "rule" in row["who"]), (False, "container", False))
            for inside in ("/bin/sh", "/opt/otro", "/opt/x/y"):
                self.assertEqual(self.runs(top + inside), (True, None))
            if top:
                for out in ("/opt/x", "/usr/lib/x/merged/bin/sh"):
                    self.assertEqual(self.runs(out)[1]["why"], "Arx no pudo decidir sobre ello (layer)")
                self.g.counts.clear()
        self.assertFalse(self.g.counts["unknown"])

    def test_what_you_allowed_runs(self):
        self.g.policy.allow = [{"path": "/opt/x"}]
        self.assertEqual(self.runs("/opt/x"), (True, None))
        self.g.policy.deny_sha256 = {"0" * 64}
        with mock.patch.object(gate.os, "pread", side_effect=OSError(errno.EIO, "x")):
            self.assertEqual(self.runs("/opt/x"), (True, None))
            self.assertEqual(self.runs("/bin/sh")[1]["who"]["rule"], "unknown")    # lo de la imagen, si se sabe qué es

    def test_a_file_that_was_taken_away_did_not_come_in_the_image(self):
        self.assertFalse(self.runs("/opt/z (deleted)")[0])
        os.rename(os.path.join(self.upper, "opt", "x"), os.path.join(self.upper, "opt", "y (deleted)"))
        self.assertFalse(self.runs("/opt/y (deleted)")[0])

    def test_what_cannot_be_looked_at_is_not_known(self):
        self.assertIs(containers.drifted("/bin/sh", self.upper), False)
        real = os.open
        for code, known in ((errno.EMFILE, False), (errno.EACCES, False), (errno.EIO, False), (errno.ENOTDIR, True),
                            (errno.ELOOP, True), (errno.ENOENT, True)):
            def opens(path, *a, code=code, **k):
                if k.get("dir_fd") is not None:
                    raise OSError(code, "x")
                return real(path, *a, **k)
            with mock.patch.object(containers.os, "open", opens):
                self.assertEqual(containers.drifted("/bin/sh", self.upper), False if known else None)
                allowed, row = self.runs("/bin/sh")
            self.assertEqual((allowed, (row or {}).get("why")), (known, None if known else "Arx no pudo decidir sobre ello (layer)"))
        with mock.patch.object(containers.os, "stat", side_effect=OSError(errno.EIO, "x")):
            self.assertIsNone(containers.drifted("/opt/x", self.upper))
        self.assertIsNone(containers.drifted("/bin/sh", self.upper + "/no-esta"))      # sin la capa no se sabe nada


class TheStatusSaysIt(Base):
    def test_how_many(self):
        self.g.handle(self.efd, 7)
        gate._save_status(self.g)
        self.assertEqual(config.read_json(gate._state_path(), {})["counts"]["unknown"], 1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gate_cli.run(types.SimpleNamespace(gate_cmd=None))
        self.assertIn("1 no se pudieron decidir", out.getvalue())
        self.assertTrue(json.dumps(list(self.g.queue)))


if __name__ == "__main__":
    unittest.main()

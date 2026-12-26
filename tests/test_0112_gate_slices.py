"""0.1.2 · el gate y los servicios que no están en system.slice.

  · `unitpath.service`: de qué servicio es un cgroup, por su ruta;
  · quién ejecuta desde un sitio escribible y quién abre un fichero sensible, en cualquier slice;
  · un gate que ya impedía da a esos servicios una semana: aprende lo que solo root pudo dejar donde está, y lo demás espera
    a que lo acepte una persona."""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, obstime  # noqa: E402
from arx.modules import bpflsm, containers, fsworker, gate, gate_cli, response, unitpath, vitals  # noqa: E402

WEB, API = "web.slice/app.service", "web.slice/web-api.slice/api.service"
INNER = "machine.slice/systemd-nspawn@uno.service/payload/system.slice/nginx.service"
DAY = 86400


class Paths(unittest.TestCase):
    def test_a_service_is_the_first_unit_below_the_slices(self):
        for cg, path, unit in (
                ("system.slice/nginx.service", "system.slice/nginx.service", "nginx.service"),
                ("system.slice/nginx.service/worker/x.service", "system.slice/nginx.service", "nginx.service"),
                ("system.slice/foo.service/system.slice/bar.service", "system.slice/foo.service", "foo.service"),
                ("system.slice/system-postgresql.slice/postgresql@17-main.service",
                 "system.slice/system-postgresql.slice/postgresql@17-main.service", "postgresql@17-main.service"),
                (WEB, WEB, "app.service"),
                ("a.slice/a-b.slice/a-b-c.slice/hondo.service/sub", "a.slice/a-b.slice/a-b-c.slice/hondo.service",
                 "hondo.service"),
                ("raiz.service", "raiz.service", "raiz.service"),
                ("/web.slice/app.service/", WEB, "app.service")):
            self.assertEqual(unitpath.service(cg), (path, unit), cg)

    def test_an_account_is_not_a_service_and_a_nested_system_has_its_own(self):
        for cg in ("user.slice/user-1000.slice/session-3.scope", "user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
                   "user.slice/user-1000.slice/user@1000.service/system.slice/nginx.service", "init.scope", "", None,
                   "web.slice", "system.slice/docker-abc.scope", "web.slice/app.scope/x.service", "web.slice/ma lo.service",
                   "machine.slice/libpod-abc.scope"):
            self.assertIsNone(unitpath.service(cg), cg)
        for outer in ("lxc.payload.uno", "machine.slice/systemd-nspawn@uno.service/payload"):
            cg = f"{outer}/system.slice/nginx.service"
            self.assertEqual(unitpath.service(cg), (cg, "nginx.service"))

    def test_a_name_is_of_this_system_and_a_path_of_that_unit(self):
        inner = ("lxc.payload.uno/system.slice/nginx.service", "machine.slice/systemd-nspawn@u.service/payload/system.slice/nginx.service",
                 "machine.slice/system.slice/nginx.service", "user.slice/system.slice/nginx.service")
        for path in ("system.slice/nginx.service", "web.slice/web-api.slice/nginx.service", "nginx.service"):
            self.assertTrue(unitpath.on_host(path), path)
            self.assertEqual(unitpath.label(path), "nginx.service")
            self.assertTrue(unitpath.named("nginx.service", path))
        for path in inner:
            self.assertFalse(unitpath.on_host(path), path)
            self.assertEqual(unitpath.label(path), path)
            self.assertFalse(unitpath.named("nginx.service", path))
            self.assertTrue(unitpath.named("/" + path, path))
        self.assertTrue(unitpath.named(WEB, WEB))
        self.assertFalse(unitpath.named(WEB, "system.slice/app.service"))

    def test_this_system_is_the_one_arx_runs_in(self):
        with mock.patch.object(containers, "own_root", lambda: "system.slice/docker-abc.scope"):
            self.assertEqual(unitpath.label("system.slice/docker-abc.scope/system.slice/nginx.service"), "nginx.service")
            self.assertFalse(unitpath.on_host("system.slice/docker-abc.scope/lxc.payload.uno/system.slice/nginx.service"))

    def test_apart_is_a_slice_of_its_own(self):
        self.assertTrue(unitpath.apart(WEB + "/sub"))
        for cg in ("system.slice/nginx.service", "system.slice/system-x.slice/x@1.service", "user.slice/user-0.slice", ""):
            self.assertFalse(unitpath.apart(cg), cg)


class Running(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for p in ("a.slice/x.service", WEB, "web.slice/web-api.slice/api.service/sub", "a.slice/a-b.slice/a-b-c.slice/h.service",
                  "system.slice/nginx.service", "system.slice/arx.service", "machine.slice/systemd-nspawn@u.service",
                  "user.slice/user-1000.slice/user@1000.service", "raiz.service"):
            (self.d / p).mkdir(parents=True)

    def test_the_services_of_every_slice_at_the_heights_the_kernel_looks_at(self):
        got = unitpath.running(str(self.d), bpflsm.UNIT_LEVELS)
        self.assertEqual(got[:2], [("system.slice/arx.service", "arx.service"), ("system.slice/nginx.service", "nginx.service")])
        self.assertEqual(sorted(got[2:]), [("a.slice/x.service", "x.service"), (WEB, "app.service"),
                                           ("web.slice/web-api.slice/api.service", "api.service")])

    def test_what_the_kernel_program_gets(self):
        for skip in ({"x.service"}, {"a.slice/x.service"}):
            got = gate.service_cgroups(skip=skip, root=str(self.d))
            self.assertEqual(got, {os.stat(self.d / p).st_ino: p.rsplit("/", 1)[-1] for p in
                                   ("system.slice/nginx.service", WEB, API)})


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": f"{d}/s", "ARX_CONFIG_DIR": f"{d}/c"})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(f"{d}/s")
        os.makedirs(f"{d}/c")
        self.cg = {}
        p = mock.patch.object(gate, "_read", lambda path, limit=8192: self.cg.get(path, ""))
        p.start()
        self.addCleanup(p.stop)

    def as_pid(self, pid, cgroup):
        self.cg[f"/proc/{pid}/cgroup"] = f"0::/{cgroup}\n"

    kept = {}

    def state(self, days, **apart):
        self.kept = {"apart": {"week": obstime.mark(-days * DAY), "done": days * DAY, **apart}}

    def loose(self):
        return json.loads(json.dumps(self.kept))

    def keep_loose(self, parts):
        self.kept = parts
        return True

    def guard_said(self):
        return {}

    def saved(self):
        return self.loose()


class Who(Base):
    def test_who_runs_and_who_opens(self):
        self.as_pid(20, WEB + "/sub")
        self.assertEqual(gate.who(20), {"kind": "service", "unit": "app.service", "cgroup": WEB + "/sub"})
        self.cg["/proc/20/stat"] = "20 (app) S 1 " + " ".join(["0"] * 17) + " 555 0"
        with mock.patch.object(gate.os, "readlink", lambda p: "/opt/app/app"), \
                mock.patch.object(gate.os, "stat", lambda p: mock.Mock(st_uid=33)):
            got = gate.file_identity(20)
        self.assertEqual((got["unit"], got["exe"], got["start"], got["uid"]), (WEB, "/opt/app/app", 555, 33))
        self.as_pid(21, "user.slice/user-1000.slice/user@1000.service/app.slice/x.service")
        self.assertEqual(gate.who(21)["kind"], "session")
        self.assertIsNone(gate.file_identity(21))


def owned(path, uid=0, mode=0o755, top=0o755, ino=7):
    """Lo que dice el trabajador de un fichero y de cada directorio por encima, todos de root menos el fichero y su carpeta."""
    rows, cur = [[path, {"uid": uid, "mode": 0o100755, "dev": 1, "ino": ino}, None]], os.path.dirname(path)
    rows.append([cur, {"uid": uid, "mode": 0o40000 | mode, "dev": 1, "ino": 2}, None])
    while cur != "/":
        cur = os.path.dirname(cur)
        rows.append([cur, {"uid": 0, "mode": 0o40000 | top, "dev": 1, "ino": 3}, None])
    return rows


class Learning(Base):
    TOOL, DROP = "/srv/app/bin/tool", "/tmp/app/helper"

    def setUp(self):
        super().setUp()
        self.as_pid(1, WEB)
        self.as_pid(2, "system.slice/nginx.service")
        self.as_pid(3, API + "/sub")
        self.asked = []

        def call(req, deadline_s=10.0, anyos=False):
            self.asked.append((req["path"], deadline_s))
            path = req["path"]
            return {"chain": owned(path) if path.startswith("/srv/") else owned(path, 33, top=0o1777)}, b""
        p = mock.patch.object(fsworker, "call", call)
        p.start()
        self.addCleanup(p.stop)
        self.same = mock.patch.object(gate.os, "fstat", lambda fd: mock.Mock(st_dev=1, st_ino=7, st_uid=0))

    def gate(self, mode="prevent", cfg=None):
        libc = mock.Mock()
        with mock.patch.object(gate, "_libc", lambda: libc):
            g = gate.Gate(cfg or {}, mode=mode)
        g.take_loose(self)                                                                     # lo sellado: test_0112_gate_sellado
        g.zones = {}
        g.tops = ["/tmp", "/srv/app"]
        self.answers = []
        g._respond = lambda efd, allow: self.answers.append(allow)
        g._settle_soon = g.settle
        return g

    def run_from(self, g, path, pid=1):
        g.queue.clear()
        with open(os.devnull, "rb") as f, mock.patch.object(gate, "_fd_path", lambda fd: path), self.same:
            g.handle(f.fileno(), pid)
        return self.answers[-1], (g.queue[-1]["action"] if g.queue else None)

    def test_what_only_root_put_there_is_learned(self):
        self.state(3)
        g = self.gate()
        self.assertEqual(self.run_from(g, self.TOOL), (True, "learned"))
        self.assertEqual(self.run_from(g, self.TOOL), (True, None))                            # ya lo sabe
        self.assertEqual(self.run_from(g, self.TOOL, pid=2), (False, "denied"))                # el de siempre, como siempre
        self.assertTrue(g.keep_loose())
        self.assertEqual((self.saved()["apart"]["habits"], self.saved()["apart"]["pending"]), ([[WEB, self.TOOL]], []))
        self.state(8, habits=self.saved()["apart"]["habits"])
        g = self.gate()
        g.load_policy()                                                                        # cambió la configuración
        self.assertEqual(self.run_from(g, self.TOOL), (True, None))
        self.assertEqual(self.run_from(g, "/srv/app/bin/otro"), (False, "denied"))
        for pid in (2, 3):                                                                     # de su servicio, no de todos
            self.assertEqual(self.run_from(g, self.TOOL, pid=pid), (False, "denied"))

    def test_what_others_can_write_runs_that_week_and_waits_for_a_person(self):
        self.state(3)
        g = self.gate()
        self.assertEqual(self.run_from(g, self.DROP), (True, "pending"))
        self.assertAlmostEqual(g.queue[-1]["until"], time.time() + 4 * DAY, delta=60)
        self.assertEqual(self.run_from(g, self.DROP), (True, None))                            # dicho, como mucho una vez por hora
        with mock.patch.object(gate, "APART_SAID_S", 0.0):
            self.assertEqual(self.run_from(g, self.DROP), (True, "pending"))
        self.assertEqual((g.apart.habits, g.apart.pending), (set(), {(WEB, self.DROP)}))
        self.assertEqual((g.counts["would_deny"], g.counts["denied"]), (3, 0))
        self.assertTrue(g.keep_loose())
        self.state(8, pending=self.saved()["apart"]["pending"])
        g = self.gate()
        self.assertEqual(self.run_from(g, self.DROP), (False, "denied"))
        self.assertTrue(gate.accept_habit(f"{WEB}|{self.DROP}"))
        self.assertTrue(gate.accept_habit(f"{WEB}|{self.DROP}"))
        self.assertEqual(config.load_config()["gate"]["allow"], [{"unit": "app.service", "path": self.DROP}])
        self.assertEqual(self.run_from(self.gate(cfg=config.load_config()), self.DROP), (True, None))

    def test_only_an_item_of_a_service_is_accepted(self):
        for bad in ("", "app.service", f"{WEB}|", f"{WEB}|tmp/x", "|/tmp/x", "uid:33|/tmp/x"):
            self.assertFalse(gate.accept_habit(bad), bad)

    def test_the_answer_does_not_wait_for_whose_it_is(self):
        g, order = self.gate(), []
        g._respond = lambda efd, allow: order.append(("answer", allow))
        g.apart.note = lambda *a: order.append("note")
        with open(os.devnull, "rb") as f, mock.patch.object(gate, "_fd_path", lambda fd: self.DROP):
            g.handle(f.fileno(), 1)
        self.assertEqual(order, [("answer", True), "note"])
        self.assertTrue(gate.only_root_put(self.TOOL))
        self.assertLessEqual(self.asked[-1][1], 0.5)

    def test_no_run_waits_for_whose_the_one_before_is(self):
        g, may, asked = self.gate(), threading.Event(), threading.Event()
        del g._settle_soon
        self.addCleanup(g.release_begun.set)
        self.addCleanup(may.set)
        real = gate.only_root_put

        def slow(*a):
            asked.set()
            may.wait(20)
            return real(*a)
        with mock.patch.object(gate, "only_root_put", slow):
            self.assertEqual(self.run_from(g, self.TOOL), (True, None))
            self.assertTrue(asked.wait(20))
            first = g.settler
            self.assertEqual(self.run_from(g, self.TOOL), (True, None))                        # ya está preguntado
            self.assertEqual(self.run_from(g, self.DROP), (True, None))
            self.assertEqual((len(self.answers), g.apart.habits, g.apart.pending), (3, set(), set()))
            self.assertEqual(g.apart.dump()["pending"], [])                                     # se guarda cuando se sabe
            self.assertEqual(g.apart._each[WEB], 2)
            g.written.clear()
            may.set()
            for _ in range(400):
                if len(g.queue) == 2:
                    break
                time.sleep(0.05)
        self.assertEqual([(e["action"], e["path"], e["who"]["unit"]) for e in g.queue],
                         [("learned", self.TOOL, "app.service"), ("pending", self.DROP, "app.service")])
        self.assertTrue(g.written.is_set())
        self.assertEqual((g.apart.habits, g.apart.pending, g.settler is first), ({(WEB, self.TOOL)}, {(WEB, self.DROP)}, True))

    def test_one_thread_notes_while_the_other_asks(self):
        apart, w = gate.Apart({}), {"kind": "service", "cgroup": WEB}
        lock, touched = apart._lock, []

        class Held(dict):                                                                       # lo toca quien tiene el cerrojo
            def __iter__(self):
                touched.append(lock.locked())
                return super().__iter__()

            def __setitem__(self, *a):
                touched.append(lock.locked())
                super().__setitem__(*a)

            def __delitem__(self, *a):
                touched.append(lock.locked())
                super().__delitem__(*a)
        apart._ask = Held()
        fails, done, n = [], threading.Event(), 4000

        def ask():
            try:
                while not done.is_set() or apart.asking():
                    apart.settle()
            except Exception as err:  # noqa: BLE001 - lo mira la prueba
                fails.append(err)

        every = sys.getswitchinterval()
        self.addCleanup(sys.setswitchinterval, every)
        sys.setswitchinterval(1e-6)
        with mock.patch.object(gate, "only_root_put", lambda *a: True), mock.patch.object(gate, "APART_EACH", n):
            t = threading.Thread(target=ask, daemon=True)
            t.start()
            for i in range(n):
                apart.note(f"/srv/{chr(97 + i // 676 % 26)}{chr(97 + i // 26 % 26)}{chr(97 + i % 26)}/tool", w)
            done.set()
            t.join(30)
        self.assertEqual((fails, t.is_alive(), len(apart.habits), apart._each[WEB]), ([], False, n, n))
        self.assertTrue(len(touched) >= 3 * n and all(touched))
        with mock.patch.object(gate, "only_root_put", lambda *a: not lock.locked()), \
                mock.patch.object(gate, "APART_EACH", n + 1):                                   # se pregunta sin él
            apart.note("/srv/other/tool", w)
            self.assertEqual(apart.settle()["action"], "learned")
        self.assertIsNone(apart.settle())

    def test_the_thread_counts_what_fails_and_goes_on(self):
        g, real, times = self.gate(), gate.Apart.settle, []
        del g._settle_soon
        self.addCleanup(g.release_begun.set)

        def once(apart):
            times.append(1)
            if len(times) == 1:
                raise ValueError("x")
            return real(apart)
        before = vitals.silenced_status(50)["total"]
        with mock.patch.object(gate, "SETTLE_AGAIN_S", 0.05), mock.patch.object(gate.Apart, "settle", once):
            self.run_from(g, self.TOOL)
            for _ in range(400):
                if g.apart.habits:
                    break
                time.sleep(0.05)
        self.assertEqual(g.apart.habits, {(WEB, self.TOOL)})                                    # sin otro exec que lo pida
        self.assertTrue(g.settler.is_alive())
        self.assertEqual(vitals.silenced_status(50)["total"], before + 1)

    def test_without_room_for_a_thread_it_is_asked_with_the_next(self):
        g = self.gate()
        del g._settle_soon
        with mock.patch.object(gate.threading, "Thread", side_effect=RuntimeError("can't start new thread")):
            self.assertEqual(self.run_from(g, self.TOOL), (True, None))
        self.assertTrue(g.apart.asking())
        g._settle_soon = g.settle
        self.run_from(g, self.DROP)
        self.assertEqual((g.apart.habits, g.apart.pending), ({(WEB, self.TOOL)}, {(WEB, self.DROP)}))

    def test_who_could_have_put_a_file_there(self):
        said = {}
        with mock.patch.object(fsworker, "call", lambda req, deadline_s=0: said["is"]), self.same:
            for rows, want in ((owned("/srv/a/b"), True), (owned("/srv/a/b", uid=33), False), (owned("/srv/a/b", mode=0o775), False),
                               (owned("/srv/a/b", top=0o1777), False), (owned("/srv/a/b", mode=0o757), False),
                               ([*owned("/srv/a/b"), ["/x", None, "gone"]], False), (owned("/srv/a/b", ino=8), False), ([], False)):
                said["is"] = ({"chain": rows}, b"")
                self.assertEqual(gate.only_root_put("/srv/a/b", (1, 7)), want, rows)
            for none in (None, (None, b"")):
                said["is"] = none
                self.assertFalse(gate.only_root_put("/srv/a/b", (1, 7)))
            said["is"] = ({"chain": [["/srv/a/b"]]}, b"")
            before = vitals.silenced_status(50)["total"]
            self.assertFalse(gate.only_root_put("/srv/a/b", (1, 7)))
            self.assertEqual(vitals.silenced_status(50)["total"], before + 1)

    def test_the_week_is_observed_time_whatever_the_clock_says(self):
        self.state(3)
        for jump in (-400 * DAY, 400 * DAY):
            with mock.patch.object(gate.time, "time", lambda at=time.time() + jump: at):
                a = gate.Apart(self.saved()["apart"])
                self.assertTrue(a.learning())
                self.assertAlmostEqual(a.elapsed(), 3 * DAY, delta=60)
        with mock.patch.object(gate.time, "monotonic", lambda at=time.monotonic() + 5 * DAY: at):
            self.assertFalse(a.learning())                                                     # y se cumple sin reiniciar el gate
        self.assertFalse(gate.Apart({"week": obstime.mark(-8 * DAY), "done": 0}).learning())

    def test_the_week_starts_once(self):
        first = gate.Apart({})
        self.assertTrue(first.begins and first.learning())
        self.assertAlmostEqual(first.elapsed(), 0, delta=5)
        ahead = {"e": obstime.mark()["e"], "o": obstime.mark(DAY)["o"]}
        for st in (None, [], {"over": True}, {"week": ahead}, {"since": time.time() + DAY}, {"week": None, "habits": 3}, {"done": -1}, {"done": "x"},
                   {"done": float("nan")}, {"done": True, "week": 7}, {"habits": [1, ["a"]], "pending": "x"}):
            a = gate.Apart(st)
            self.assertFalse(a.begins or a.learning(), st)
            self.assertEqual((a.habits, a.pending), (set(), set()))
        self.assertAlmostEqual(gate.Apart({"week": ahead, "done": 3 * DAY}).elapsed(), 3 * DAY, delta=60)

    def test_another_observed_clock_goes_on_from_what_was_saved(self):
        self.state(3)
        obstime._cache.clear()
        os.unlink(obstime._path())
        a = gate.Apart(self.saved()["apart"])
        self.assertAlmostEqual(a.elapsed(), 3 * DAY, delta=60)
        self.assertAlmostEqual(obstime.elapsed(a.dump()["week"]), 3 * DAY, delta=60)

    def test_the_beginning_is_written_at_once(self):
        g = self.gate()
        self.assertTrue(g.apart.begins and g.keep_loose())
        self.assertLess(self.saved()["apart"]["done"], 5)
        self.assertAlmostEqual(obstime.elapsed(self.saved()["apart"]["week"]), 0, delta=60)
        self.assertFalse(g.apart.begins)
        again = self.gate()
        self.assertTrue(again.apart.learning() and not again.apart.begins)                     # el siguiente sigue la misma
        with mock.patch.object(self, "keep_loose", side_effect=AssertionError("dos veces"), create=True):
            self.assertTrue(g.keep_loose())
        g = self.gate()
        g.apart.pending.add((WEB, "/tmp/z"))
        with mock.patch.object(self, "keep_loose", lambda parts: False):
            self.assertFalse(g.keep_loose())
        self.assertEqual(self.saved()["apart"]["pending"], [])
        with mock.patch.object(config, "disk_resting", lambda: True), \
                mock.patch.object(self, "keep_loose", side_effect=AssertionError("en reposo")):
            self.assertFalse(g.keep_loose())
        self.assertTrue(g.keep_loose())                                                        # y lo reintenta
        self.assertEqual(self.saved()["apart"]["pending"], [[WEB, "/tmp/z"]])

    def test_the_service_writes_it_before_the_slow_part_of_its_start(self):
        import inspect
        src = inspect.getsource(gate._run_service)
        self.assertLess(src.index("keeper.sync()"), src.index("g.take_loose(keeper)"))
        self.assertLess(src.index("g.take_loose(keeper)"), src.index("g.keep_loose()"))
        self.assertLess(src.index("g.keep_loose()"), src.index("g.bpf_sync()"))

    def test_what_goes_of_the_week_is_saved_as_it_goes(self):
        a = gate.Apart({"done": 0})
        before = a.stamp()
        with mock.patch.object(gate.time, "monotonic", lambda at=time.monotonic() + 5 * 3600: at):
            self.assertNotEqual(a.stamp(), before)
            self.assertAlmostEqual(a.dump()["done"], 5 * 3600, delta=60)
        g = self.gate()
        gate._save_status(g)
        with mock.patch.object(config, "write_json", side_effect=AssertionError("igual")):
            gate._save_status(g)
        g.apart.pending.add((WEB, "/tmp/z"))
        gate._save_status(g)
        shown = config.read_json(gate._state_path(), {})["learning"]                           # lo que enseña arx gate status
        self.assertEqual((shown["pending"], shown["habits"]), ([[WEB, "/tmp/z"]], []))
        self.assertAlmostEqual(shown["until"], time.time() + 7 * DAY, delta=60)

    def test_a_gate_that_only_observes_learns_nothing(self):
        g = self.gate("observe")
        self.assertEqual(self.run_from(g, self.TOOL), (True, "would_deny"))
        self.assertEqual((g.apart.habits, g.apart.pending), (set(), set()))

    def test_a_malicious_hash_is_denied_and_never_learned(self):
        g = self.gate()
        g.policy.deny_sha256 = {"a" * 64}
        g.policy.sha256 = lambda fd: "a" * 64
        self.assertEqual(self.run_from(g, self.TOOL), (False, "denied"))
        self.assertEqual((g.apart.habits, g.apart.pending), (set(), set()))

    def test_each_service_has_its_own_room(self):
        g = self.gate()
        with mock.patch.object(gate, "APART_EACH", 3):
            got = [self.run_from(g, f"/tmp/{i}/run")[1] for i in range(6)]
            self.assertEqual(got, ["pending"] * 4 + [None] * 2)                                # la cuarta dice que no caben más
            self.assertEqual(self.run_from(g, "/srv/app/bin/otra"), (True, None))              # corre, y no se aprende
            self.assertEqual(self.run_from(g, self.TOOL, pid=3), (True, "learned"))            # el sitio de los demás, intacto
            g2 = gate.Apart(json.loads(json.dumps(g.apart.dump())))
            self.assertEqual(g2.note("/srv/app/bin/otra", {"kind": "service", "cgroup": WEB})["full"], True)
        self.assertEqual((len(g.apart.pending), g.apart.habits), (3, {(API, self.TOOL)}))
        with mock.patch.object(gate, "APART_UNITS", 2):
            self.assertTrue(g.apart.note("/srv/x", {"kind": "service", "cgroup": "b.slice/b.service"})["full"])
        self.assertTrue(gate.Apart({}).note("/srv/" + "x" * 600, {"kind": "service", "cgroup": WEB})["full"])

    def test_one_alone_is_not_something_general(self):
        for obj, name, value in ((gate, "_uid", 0), (gate.actorkey, "loginuid", None)):   # servicios que corren como root
            p = mock.patch.object(obj, name, lambda pid, value=value: value)
            p.start()
            self.addCleanup(p.stop)
        g = self.gate()
        g.apart._done = 8 * DAY
        for i in range(5 * gate.AVALANCHE):
            self.assertEqual(self.run_from(g, f"/tmp/h{i}"), (False, "denied"))
        for pid in (2, 3):
            self.run_from(g, "/tmp/uno", pid=pid)
        self.as_pid(4, "system.slice/otro.service")
        for pid, asks in ((3, []), (4, ["break_ask"])):                                        # tres servicios, no; cuatro, sí
            self.run_from(g, "/tmp/dos", pid=pid)
            g.queue.clear()
            g.break_poll()
            self.assertEqual([e["action"] for e in g.queue], asks)
        self.assertEqual((g.mode, g.queue[0]["units"][0]), ("prevent", "otro.service"))

    def test_a_rule_with_a_name_is_for_the_unit_of_this_system(self):
        zone = {"kind": "dir", "name": "/tmp"}
        for unit, here, inside in (("nginx.service", False, True), (INNER, True, False), ("system.slice/nginx.service", False, True)):
            pol = gate.Policy({"gate": {"allow": [{"unit": unit, "path": "/tmp/x"}]}}, admins=set())
            self.as_pid(4, INNER)
            self.assertEqual(gate.decide("/tmp/x", 2, zone, pol)[0], here, unit)
            deny, why, _w = gate.decide("/tmp/x", 4, zone, pol)
            self.assertEqual(deny, inside, unit)
            self.assertTrue(not deny or INNER in why, why)
        self.as_pid(5, "lxc.payload.uno/system.slice/nginx.service")                            # un sistema entero en un contenedor
        self.as_pid(6, "system.slice/lxc@uno.service/lxc.payload.uno/system.slice/nginx.service")
        for unit, runs in (("nginx.service", []), ("lxc@uno.service", []), ("lxc.payload.uno/system.slice/nginx.service", [5])):
            pol = gate.Policy({"gate": {"allow": [{"unit": unit, "path": "/tmp/x"}]}}, admins=set())
            self.assertEqual([p for p in (5, 6) if not gate.decide("/tmp/x", p, zone, pol)[0]], runs, unit)
        pol = gate.Policy({}, admins=set())
        pol.learned = {("system.slice/nginx.service", "/tmp/x")}
        self.assertEqual([gate.decide("/tmp/x", pid, zone, pol)[0] for pid in (2, 4)], [False, True])

    def test_the_kernel_program_waits_for_the_week_and_for_what_it_would_decide(self):
        running = [("system.slice/nginx.service", "nginx.service"), (WEB, "app.service"), ("b.slice/b.service", "b.service")]
        a = gate.Apart({})
        self.assertEqual(a.held(running, ["/tmp"]), {WEB, "b.slice/b.service"})
        self.assertEqual(gate.Apart().held(running, ["/tmp"]), set())
        a = gate.Apart({"done": 8 * DAY, "habits": [[WEB, "/run/user/0/x"]], "pending": [["b.slice/b.service", "/tmp/x"]]})
        self.assertEqual(a.held(running, ["/tmp", "/run/user/0"]), {WEB})
        for zones in ([], ["/tmp"], ["/run/us"]):
            self.assertEqual(a.held(running, zones), set(), zones)

    def test_the_backend_sync_leaves_them_out(self):
        self.state(8, habits=[[WEB, "/dev/shm/x"], [API, "/srv/app/x"]])
        g = self.gate()
        g.zones = {1: {"fs": "tmpfs", "kind": "tmpfs", "path": "/dev/shm"}, 2: {"kind": "dir", "path": "/srv/app"}}
        g.tops = []
        g.cfg = {"gate": {"mode": "prevent", "backend": "bpf-lsm"}}
        g.bpf, asked = mock.Mock(), []
        with mock.patch.object(unitpath, "running", lambda root, levels: [(WEB, "app.service"), (API, "api.service")]), \
                mock.patch.object(gate, "service_cgroups", lambda skip=None, root=None: asked.append(skip) or {}), \
                mock.patch.object(g, "_kernel_users", lambda: []), mock.patch.object(g, "_bpf_pin", lambda: None):
            g.bpf_sync()
            g.tops = ["/srv/app"]                               # y las carpetas que el núcleo decide por su raíz
            g.bpf_sync()
        self.assertEqual(asked, [{WEB}, {WEB, API}])

    def event(self, action="pending", cgroup=WEB, path=None, **kw):
        unit = cgroup.rsplit("/", 1)[-1]
        return {"at": time.time(), "action": action, "path": path or self.DROP, "pid": 9, "why": "w",
                "who": {"kind": "service", "unit": unit, "cgroup": cgroup}, **kw}

    def test_what_waits_is_said_high_and_accepted_by_a_person(self):
        until = time.time() + 2 * DAY
        day = time.strftime("%Y-%m-%d", time.gmtime(until))
        f, full, seen = gate.findings([self.event(until=until), self.event(until=until), self.event(full=True, until=until),
                                       self.event("learned")]) + [None]
        self.assertEqual((f["kind"], f["sev"], f["set"], f["item"], f["target"]["unit"]),
                         ("gate_pending", "high", "gate_habit", f"{WEB}|{self.DROP}", "app.service"))
        self.assertIn(day, f["detail"])
        self.assertIn(f"arx gate allow {self.DROP} --unit app.service", f["why"])
        self.assertEqual((full["kind"], full.get("set")), ("gate_pending", None))
        self.assertIn(str(gate.APART_EACH), full["detail"])
        self.assertIn(b'"action": "pending"', gate.WAKE_ACTIONS)
        entry = {"set": f["set"], "item": f["item"], "detail": f["detail"], "kind": f["kind"]}
        from arx.modules.response import findings_store
        with mock.patch.object(findings_store, "load_findings", lambda: {"abc": dict(entry)}):
            self.assertIsNone(response.accept("abc", by="ai"))
            self.assertFalse((config.load_config() or {}).get("gate"))
            self.assertTrue(response.accept("abc", by="ana").startswith("✓"))
        self.assertEqual(config.load_config()["gate"]["allow"], [{"unit": "app.service", "path": self.DROP}])

    def test_what_is_accepted_is_for_that_unit_and_no_other(self):
        host, tool = "system.slice/app.service", "/tmp/x/run"
        self.assertTrue(gate.accept_habit(f"{INNER}|{tool}"))
        self.assertEqual(config.load_config()["gate"]["allow"], [{"unit": INNER, "path": tool}])
        self.assertTrue(gate.accept_habit(f"{host}|{tool}"))
        self.assertEqual(config.load_config()["gate"]["allow"][1:], [{"unit": "app.service", "path": tool}])

    def test_what_waits_is_said_while_arx_learns_and_is_never_proposed_as_normal(self):
        from arx.modules import guard, proposals
        self.assertIn("gate_pending", guard.LEARNING_KINDS)
        self.assertIn("gate_habit", proposals._BEHAVIOR_SETS)

    def test_the_same_name_inside_and_outside_are_two(self):
        host = "system.slice/nginx.service"
        got = gate.findings([self.event("denied", host), self.event("denied", INNER)])
        self.assertEqual([f["target"]["unit"] for f in got], ["nginx.service", None])
        self.assertIn(INNER, got[1]["detail"])
        self.assertEqual(len({f["fp_key"] for f in got}), 2)
        with open(gate.events_path(), "w", encoding="utf-8", newline="\n") as out:
            out.writelines(json.dumps(e) + "\n" for e in (self.event("denied", host), self.event("pending", INNER), self.event("learned")))
        self.assertEqual(gate_cli._observed_habits(), {(host, self.DROP): 1, (INNER, self.DROP): 1})
        self.assertEqual([gate_cli._habit_rule(u, "/tmp/x")["unit"] for u in (host, WEB, INNER)], ["nginx.service", "app.service", INNER])
        for unit, want in (("nginx.service", [True, False]), (INNER, [False, True])):
            s = {"allow": [{"unit": unit, "path": "/tmp/x"}]}
            self.assertEqual([gate_cli._covered((u, "/tmp/x"), s) for u in (host, INNER)], want)
        self.assertTrue(gate_cli._covered((WEB, "/tmp/x"), {"allow": [], "learned": {(WEB, "/tmp/x")}}))

    def status(self, allow=()):
        gate._save_status(self.gate())
        said = []
        with mock.patch("builtins.print", lambda *a, **k: said.append(" ".join(map(str, a)))), \
                mock.patch.object(gate, "settings", lambda cfg=None: {**SETTINGS, "mode": "prevent", "allow": list(allow)}):
            gate_cli.run(mock.Mock(gate_cmd="status"))
        return said

    def test_the_status_says_until_when_and_what_waits(self):
        self.state(2, habits=[[WEB, self.TOOL]], pending=[[WEB, self.DROP], [INNER, "/tmp/y"]])
        with open(gate.events_path(), "w", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(self.event()) + "\n")
        until = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 5 * DAY))
        said = self.status()
        self.assertTrue([ln for ln in said if "aprendiendo" in ln and until in ln and "1 aprendidas, 2 esperan" in ln], said)
        for want in (f"arx gate allow {self.DROP} --unit app.service", f"arx gate allow /tmp/y --unit {INNER}"):
            self.assertTrue([ln for ln in said if ln.strip() == want], said)
        self.assertFalse([ln for ln in said if "denegaría" in ln], said)                       # lo que espera no se cuenta dos veces
        said = self.status(allow=[{"unit": "app.service", "path": self.DROP}, {"unit": INNER, "path": "/tmp/y"}])
        self.assertTrue([ln for ln in said if "0 esperan" in ln], said)
        self.assertFalse([ln for ln in said if "en espera" in ln], said)
        self.state(8, pending=[[WEB, self.DROP]])
        self.assertFalse([ln for ln in self.status() if "aprendiendo" in ln or "en espera" in ln])


SETTINGS = gate.settings({})

if __name__ == "__main__":
    unittest.main()

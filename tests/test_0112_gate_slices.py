"""0.1.2 · el gate y los servicios que no están en system.slice.

  · `unitpath.service`: de qué servicio es un cgroup, por su ruta;
  · quién ejecuta desde un sitio escribible y quién abre un fichero sensible, en cualquier slice;
  · un gate que ya impedía aprende una semana lo que hacen esos servicios antes de negarlo."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import bpflsm, gate, gate_cli, unitpath  # noqa: E402

WEB = "web.slice/app.service"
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
        got = gate.service_cgroups(skip={"x.service"}, root=str(self.d))
        self.assertEqual(got, {os.stat(self.d / p).st_ino: p.rsplit("/", 1)[-1] for p in
                               ("system.slice/nginx.service", WEB, "web.slice/web-api.slice/api.service")})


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

    def state(self, **apart):
        config.write_json(gate._state_path(), {"apart": apart} if apart else {})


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


class Learning(Base):
    def setUp(self):
        super().setUp()
        self.as_pid(1, WEB)
        self.as_pid(2, "system.slice/nginx.service")

    def gate(self, mode="prevent"):
        libc = mock.Mock()
        with mock.patch.object(gate, "_libc", lambda: libc):
            g = gate.Gate({}, mode=mode)
        g.zones = {}
        g.tops = ["/tmp"]
        self.answers = []
        g._respond = lambda efd, allow: self.answers.append(allow)
        return g

    def run_from(self, g, path, pid=1):
        with open(os.devnull, "rb") as f, mock.patch.object(gate, "_fd_path", lambda fd: path):
            g.handle(f.fileno(), pid)
        return self.answers[-1], (g.queue[-1]["action"] if g.queue else None)

    def test_a_week_learning_and_then_only_the_learned_runs(self):
        self.state(since=time.time() - 3 * DAY)
        g = self.gate()
        self.assertEqual(self.run_from(g, "/tmp/app/helper"), (True, "would_deny"))
        self.assertEqual(self.run_from(g, "/tmp/app/helper", pid=2), (False, "denied"))       # el de siempre, como siempre
        gate._save_status(g)
        st = json.loads(Path(gate._state_path()).read_text())
        self.assertEqual(st["apart"]["habits"], [["app.service", "/tmp/app/helper"]])
        st["apart"]["since"] = time.time() - (gate.OBSERVE_DAYS + 1) * DAY
        config.write_json(gate._state_path(), st)
        g = self.gate()
        g.load_policy()                                                                        # cambió la configuración
        self.assertEqual(self.run_from(g, "/tmp/app/helper")[0], True)
        self.assertEqual(len(g.queue), 0)                                                      # aprendido: ni se anota
        self.assertEqual(self.run_from(g, "/tmp/app/otro"), (False, "denied"))
        self.assertEqual(self.run_from(g, "/tmp/app/helper", pid=2), (False, "denied"))        # de su servicio, no de todos

    def test_the_week_starts_with_the_first_run_and_survives_a_restart(self):
        g = self.gate()
        self.assertTrue(g.apart.learning())
        gate._save_status(g)
        self.assertEqual(self.gate().apart.since, g.apart.since)
        for bad in (None, 7, {"since": "x", "habits": 3}, {"since": time.time() + DAY}, {"since": -1, "habits": [1, ["a"]]}):
            a = gate.Apart(bad)
            self.assertTrue(a.learning())
            self.assertLessEqual(a.since, time.time())
            self.assertEqual(a.habits, set())

    def test_a_gate_that_only_observes_learns_nothing(self):
        g = self.gate("observe")
        self.assertEqual(self.run_from(g, "/tmp/app/helper"), (True, "would_deny"))
        self.assertEqual(g.apart.habits, set())

    def test_a_malicious_hash_is_denied_and_never_learned(self):
        g = self.gate()
        g.policy.deny_sha256 = {"a" * 64}
        g.policy.sha256 = lambda fd: "a" * 64
        self.assertEqual(self.run_from(g, "/tmp/app/helper"), (False, "denied"))
        self.assertEqual(g.apart.habits, set())

    def test_the_habits_have_a_ceiling(self):
        a = gate.Apart()
        w = {"kind": "service", "unit": "app.service", "cgroup": WEB}
        with mock.patch.object(gate, "APART_HABITS_MAX", 3):
            self.assertTrue(all(a.lets(f"/tmp/h{i}", w) for i in "abcde"))
        self.assertEqual(len(a.habits), 3)

    def test_the_kernel_program_waits_for_the_week_and_for_who_learned(self):
        running = [("system.slice/nginx.service", "nginx.service"), (WEB, "app.service"), ("b.slice/b.service", "b.service")]
        a = gate.Apart()
        self.assertEqual(a.held(running), {"app.service", "b.service"})
        a.habits, a.since = {("app.service", "/tmp/x")}, time.time() - 8 * DAY
        self.assertEqual(a.held(running), {"app.service"})

    def test_the_backend_sync_leaves_them_out(self):
        g = self.gate()
        g.cfg = {"gate": {"mode": "prevent", "backend": "bpf-lsm"}}
        g.bpf, asked = mock.Mock(), []
        with mock.patch.object(unitpath, "running", lambda root, levels: [(WEB, "app.service")]), \
                mock.patch.object(gate, "service_cgroups", lambda skip=None, root=None: asked.append(skip) or {}), \
                mock.patch.object(g, "_kernel_users", lambda: []), mock.patch.object(g, "_bpf_pin", lambda: None):
            g.bpf_sync()
        self.assertEqual(asked, [{"app.service"}])

    def test_the_status_says_until_when(self):
        at = time.time() - 2 * DAY
        self.state(since=at, habits=[["app.service", "/tmp/app/helper"]])
        self.assertTrue(gate_cli._covered(("app.service", "/tmp/app/helper"), {"allow": []}))
        self.assertFalse(gate_cli._covered(("app.service", "/tmp/app/otro"), {"allow": []}))
        said = []
        with mock.patch("builtins.print", lambda *a, **k: said.append(" ".join(map(str, a)))), \
                mock.patch.object(gate, "settings", lambda cfg=None: {**SETTINGS, "mode": "prevent"}):
            gate_cli.run(mock.Mock(gate_cmd="status"))
        until = time.strftime("%Y-%m-%d", time.gmtime(at + gate.OBSERVE_DAYS * DAY))
        self.assertTrue([ln for ln in said if "aprendiendo" in ln and until in ln and "1 costumbre" in ln], said)


SETTINGS = gate.settings({})

if __name__ == "__main__":
    unittest.main()

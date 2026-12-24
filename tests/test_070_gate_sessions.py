"""B2: el gate también niega ejecutar desde un sitio escribible a la sesión de una cuenta SIN administración (la de un
empleado, la de una aplicación con shell), en fanotify y, donde está, en el núcleo (bpf-lsm, por su user-UID.slice).
Quién administra lo calcula el guardián (NSS y sudoers, también cuentas de LDAP con sesión) y lo deja en un fichero:
sin él, ninguna sesión se niega; root y quien administra, nunca."""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate, gate_cli, guard, intrusion, selfprotect  # noqa: E402

SESSION = "0::/user.slice/user-{uid}.slice/session-3.scope\n"
ZONE = {"kind": "tmpfs", "name": "/tmp", "dev": 77}


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(self.d / "s"), "ARX_CONFIG_DIR": str(self.d / "c")})
        p.start()
        self.addCleanup(p.stop)
        (self.d / "s").mkdir()
        (self.d / "c").mkdir()
        self.proc = {}
        p = mock.patch.object(gate, "_read", lambda path, limit=8192: self.proc.get(path, ""))
        p.start()
        self.addCleanup(p.stop)

    def session(self, pid, uid):
        self.proc[f"/proc/{pid}/cgroup"] = SESSION.format(uid=uid)
        self.proc[f"/proc/{pid}/status"] = f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"


class Decide(Base):
    def test_a_non_admin_account_is_denied_root_and_admins_are_not(self):
        self.session(20, 1001)
        self.session(21, 1000)
        self.session(22, 0)
        pol = gate.Policy({}, admins={1000})
        deny, why, w = gate.decide("/tmp/x", 20, ZONE, pol)
        self.assertTrue(deny)
        self.assertIn("cuenta 1001 (sin administración)", why)
        self.assertEqual(w["uid"], 1001)
        self.assertFalse(gate.decide("/tmp/x", 21, ZONE, pol)[0])
        self.assertFalse(gate.decide("/tmp/x", 22, ZONE, pol)[0])

    def test_without_knowing_who_administers_no_session_is_denied(self):
        self.session(20, 1001)
        self.assertIsNone(gate.read_admins())
        self.assertFalse(gate.decide("/tmp/x", 20, ZONE, gate.Policy({}))[0])
        self.proc["/proc/21/cgroup"] = SESSION.format(uid=1001)            # sin uid legible no hay decisión
        with self.assertRaises(gate.Unknown):
            gate.decide("/tmp/x", 21, ZONE, gate.Policy({}, admins=set()))

    def test_the_file_the_guard_writes(self):
        self.assertTrue(gate.write_admins([1000, 1002]))
        self.assertFalse(gate.write_admins([1002, 1000]))                  # igual: no se reescribe
        self.assertEqual(gate.read_admins(), {1000, 1002})
        self.session(20, 1001)
        self.assertTrue(gate.decide("/tmp/x", 20, ZONE, gate.Policy({}))[0])

    def test_an_allow_for_that_account_only(self):
        self.session(20, 1001)
        self.session(21, 1003)
        pol = gate.Policy({"gate": {"allow": [{"uid": 1001, "path": "/tmp/*/build"}, {"uid": "x", "path": "/tmp/y"}]}},
                          admins=set())
        self.assertFalse(gate.decide("/tmp/abc123de/build", 20, ZONE, pol)[0])
        self.assertTrue(gate.decide("/tmp/abc123de/build", 21, ZONE, pol)[0])   # la regla es de otra cuenta
        self.assertEqual(len(pol.allow), 1)                                       # un uid que no es número, fuera

    def test_the_kernel_decides_what_it_protects(self):
        self.session(20, 1001)
        with mock.patch.object(gate, "_cgroup_id", lambda cg: 555 if cg == "user.slice/user-1001.slice" else None):
            deny, _why, w = gate.decide("/tmp/x", 20, ZONE, gate.Policy({}, admins=set()), kernel_cgroups={555},
                                        kernel_devs={77})
        self.assertEqual((deny, w.get("kernel")), (False, True))


class Kernel(Base):
    def test_user_slices_of_non_admins_only(self):
        root = self.d / "cg"
        for name in ("user-0.slice", "user-1000.slice", "user-1001.slice", "user-1002.slice"):
            (root / "user.slice" / name).mkdir(parents=True)
        g = gate.Gate.__new__(gate.Gate)
        g.policy = gate.Policy({"gate": {"allow": [{"uid": 1002, "path": "/tmp/x"}]}}, admins={1000})
        from arx.modules import bpflsm
        with mock.patch.object(bpflsm, "CGROUP_ROOT", str(root)):
            self.assertEqual(g._kernel_users(), {1001})
            got = gate.user_cgroups({1001, 1005}, root=str(root))
        self.assertEqual(list(got.values()), ["user-1001.slice"])
        g.policy = gate.Policy({}, admins=None)
        self.assertEqual(g._kernel_users(), set())                         # sin saber quién administra: nadie


class Findings(Base):
    def test_a_denied_session_names_the_account_and_feeds_its_story(self):
        import pwd
        fake = mock.Mock(pw_name="bob")
        with mock.patch.object(pwd, "getpwuid", lambda uid: fake):
            out = gate.findings([{"action": "denied", "path": "/tmp/.x/kworker", "pid": 9,
                                  "who": {"kind": "session", "uid": 1001}, "why": "w"}])
        self.assertEqual((out[0]["kind"], out[0]["sev"], out[0]["target"]["user"]), ("gate_denied", "high", "bob"))
        self.assertIn("la cuenta bob", out[0]["detail"])
        self.assertEqual(intrusion.actor_of(out[0]), ("bob", []))
        self.assertEqual(intrusion.signal_of(out[0]), (intrusion.EXEC, 3))

    def test_observing_a_non_admin_session_still_wakes_the_guard(self):
        """P0-2: lo de observar a un servicio no despierta (puede ser frecuente); el exec de una sesión, sí."""
        self.assertNotIn(b'"action": "would_deny"', gate.WAKE_ACTIONS)
        self.session(20, 1001)
        g = gate.Gate.__new__(gate.Gate)
        g.policy, g.mode, g.zones, g.tops = gate.Policy({}, admins=set()), "observe", {}, []
        g.queue, g.counts, g.session_seen = [], __import__("collections").Counter(), {}
        g.written, g.pending_since = mock.Mock(), 0.0
        g.kernel_cgroups = g.kernel_devs = lambda: set()
        g._respond = lambda efd, allow: None
        with mock.patch.object(gate, "_fd_path", lambda efd: "/tmp/.x/kworker"), \
                mock.patch.object(gate.os, "fstat", lambda fd: mock.Mock(st_dev=77)):
            g.handle(5, 20)
        self.assertEqual([e["action"] for e in g.queue], ["would_deny", "session_exec"])


class Cli(Base):
    def test_learned_habits_of_an_account_become_its_rules(self):
        self.assertEqual(gate_cli._habit_rule("uid:1001", "/tmp/*/build"), {"uid": 1001, "path": "/tmp/*/build"})
        self.assertEqual(gate_cli._habit_rule("cron.service", "/tmp/x"), {"unit": "cron.service", "path": "/tmp/x"})
        s = {"allow": [{"uid": 1001, "path": "/tmp/*/build"}]}
        self.assertTrue(gate_cli._covered(("uid:1001", "/tmp/*/build"), s))
        self.assertFalse(gate_cli._covered(("uid:1002", "/tmp/*/build"), s))


def _slices(*names):
    """Un _cg_view cuyo árbol tiene esas carpetas en user.slice."""
    class Root:
        def listdir(self, rel):
            return [(n, True) for n in names]

    @contextlib.contextmanager
    def view(root, write=False):
        yield Root(), "user.slice", True
    return view


class GuardAdmins(Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(guard._gate_admins_state.update, dict(guard._gate_admins_state))
        guard._gate_admins_state.update(at=-1e9, sig=None, base=set(), seen={})

    def test_only_with_the_gate_on(self):
        self.assertFalse(guard._gate_admins({}))
        self.assertIsNone(gate.read_admins())

    def test_system_admins_and_a_logged_in_ldap_admin(self):
        import pwd
        cfg = {"gate": {"mode": "observe"}}
        users = {"root": 0, "ana": 1000}
        with mock.patch("arx.modules.response._admin_accounts", lambda: {"root", "ana"}), \
                mock.patch.object(pwd, "getpwnam", lambda n: mock.Mock(pw_uid=users[n])), \
                mock.patch.object(selfprotect, "_cg_view", _slices("user-1000.slice", "user-5001.slice",
                                                                   "user-5002.slice")), \
                mock.patch.object(guard, "_is_admin_uid", lambda uid: uid == 5001) as _:
            self.assertTrue(guard._gate_admins(cfg, now=0.0))
        self.assertEqual(gate.read_admins(), {0, 1000, 5001})


if __name__ == "__main__":
    unittest.main()

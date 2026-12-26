"""0.1.3 · F4: revert what an account did (`arx users revert`), item by item, after seeing the list.

  · the plan: one item per object, what would be done and how it comes back; only what is strong and still as the
    account left it is marked; weak lines, what someone else changed since, a package's file, Arx's own and a package
    change that takes others with it are said and never marked; what cannot be done says why;
  · doing it: the intention before each step and the result after, a forensic copy before touching, checked again
    right before, each step in arx undo, and --undo; sudoers only if sudo still parses;
  · the tools: a file put back from the action log's vault (never through a link), a key line out and back, units,
    packages only with the manager, accounts, a listening program, a container.
Runs with:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import actionlog, revert  # noqa: E402
from arx.modules.response import actuators, blocking, quarantine  # noqa: E402

REAL_PKG_NEVER = revert._pkg_never

T0 = 1_800_000_000.0


def act(seq, what, obj, undo, user="mallory", sure="strong", t=None, why=("kernel_audit",), arx=False):
    who = {"loginuid": 1002, "user": user, "ses": 4, **({"arx": True, "service": True} if arx else {})}
    return {"kind": "action", "what": what, "who": who, "object": obj, "undo": undo, "certainty": sure,
            "why": list(why), "when": {"t": t or T0 + seq}, "logchain": {"seq": seq}}


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                           "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(os.path.join(self.d, "state"), mode=0o700)
        os.makedirs(os.path.join(self.d, "cfg"), mode=0o700)
        self.log = []
        self.left = {}
        self.recorded = []
        self.sim = {}
        self.never = {}
        self.tokens = {}
        self.doors = ["admin"]
        self.lockout = False
        self.admins = {"admin"}
        homes = {"mallory": "/home/mallory", "alice": "/home/alice"}
        for p in (mock.patch.object(actionlog, "read", side_effect=lambda acct=None, since=None, what=(): [
                      a for a in self.log if acct is None or a["who"]["user"] == acct]),
                  mock.patch.object(revert, "still_as_left", side_effect=lambda a: self.left.get(
                      a["logchain"]["seq"], True)),
                  mock.patch.object(revert, "_simulate", side_effect=lambda u: self.sim.get(
                      u.get("package"), {"drags": [], "needed": [], "set": {u.get("package"): None}, "disk": 0})),
                  mock.patch.object(revert, "_pkg_never", side_effect=lambda u: self.never.get(u.get("package"))),
                  mock.patch.object(revert, "_state_token", side_effect=lambda it: self.tokens.get(it["id"], "same")),
                  mock.patch.object(revert, "_home", side_effect=lambda n: homes.get(n)),
                  mock.patch.object(revert, "_path_owner", side_effect=lambda p: next(
                      (n for n, h in homes.items() if p.startswith(h + "/")), "root")),
                  mock.patch.object(revert, "_reverse_deps", return_value=[]),
                  mock.patch.object(revert, "_free", return_value=1 << 40),
                  mock.patch("arx.modules.contain.admin_doors", side_effect=lambda exclude=None: list(self.doors)),
                  mock.patch.object(actionlog, "_packaged", side_effect=lambda p: p.startswith("/usr/")),
                  mock.patch.object(actionlog, "blob", side_effect=lambda sha: b"x" if sha else None),
                  # rev-013 cierre: the real guard runs; only what doors would say is set by the test
                  mock.patch.object(revert, "_leaves_nobody", side_effect=lambda n, after, since=None: self.lockout),
                  mock.patch("arx.modules.response.accounts_lock._admin_accounts",
                             side_effect=lambda: set(self.admins)),
                  mock.patch("arx.modules.contain.load", return_value={"mallory": {}}),
                  mock.patch("arx.modules.response._base.record", side_effect=self.recorded.append)):
            p.start()
            self.addCleanup(p.stop)

    def plan(self):
        return revert.plan("mallory", now=T0 + 1000)

    def by_what(self, pl):
        return {i["what"]: i for i in pl["items"]}


# ── the plan (R1, R2) ────────────────────────────────────────────────────────
class Plan(Isolated):
    def test_marked_only_what_touches_its_own_access_and_persistence(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"}),
                    act(2, "ssh_key_add", {"path": "/home/mallory/.ssh/authorized_keys", "fingerprint": "f1"},
                        {"op": "remove_key", "path": "/home/mallory/.ssh/authorized_keys", "fingerprint": "f1"}),
                    act(3, "ssh_key_add", {"path": "/home/alice/.ssh/authorized_keys", "fingerprint": "f2"},
                        {"op": "remove_key", "path": "/home/alice/.ssh/authorized_keys", "fingerprint": "f2"}),
                    act(4, "group_add", {"account": "alice", "group": "sudo"},
                        {"op": "group_remove", "account": "alice", "group": "sudo"}),
                    act(5, "password_change", {"account": "alice"}, None),
                    act(6, "package_install", {"package": "miner", "version": "1"}, {"op": "remove", "package": "miner"}),
                    act(7, "service_create", {"unit": "x.service", "path": "/etc/systemd/system/x.service"},
                        {"op": "disable_quarantine", "unit": "x.service", "path": "/etc/systemd/system/x.service"}),
                    act(8, "sudo_change", {"path": "/etc/sudoers.d/x"}, {"op": "restore", "path": "/etc/sudoers.d/x",
                                                                       "blob": "b" * 64}),
                    act(9, "sudo", {"command": "id"}, None)]
        pl = self.plan()
        by = {i["id"]: i for i in pl["items"]}
        self.assertEqual({i for i, x in by.items() if x["default"]}, {"a1", "a2"})
        for i in ("a3", "a4", "a5"):
            self.assertEqual(by[i]["needs"], "others", i)
        for i in ("a6", "a7", "a8"):
            self.assertEqual(by[i]["needs"], "system", i)
        self.assertEqual(pl["items"][0]["id"], "a3")                 # a key on another's file: first, with why
        self.assertTrue(any("volver" in w for w in by["a3"]["warnings"]))
        self.assertTrue(any("alice" in w for w in by["a4"]["warnings"]))
        self.assertNotIn("a9", by)

    def test_weak_or_changed_since_is_not_marked(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"}, sure="weak"),
                    act(2, "file_create", {"path": "/tmp/n"}, {"op": "quarantine", "path": "/tmp/n"})]
        self.left = {2: False}
        by = {i["id"]: i for i in self.plan()["items"]}
        self.assertFalse(by["a1"]["default"])
        self.assertFalse(by["a2"]["default"])

    def test_packages_never_proposed_and_what_they_take(self):
        self.log = [act(1, "package_upgrade", {"package": "openssl", "version": "3.0.2"},
                        {"op": "install_version", "package": "openssl", "version": "3.0.1"}),
                    act(2, "package_install", {"package": "libx", "version": "2"}, {"op": "remove", "package": "libx"}),
                    act(3, "package_upgrade", {"package": "web", "version": "3"},
                        {"op": "install_version", "package": "web", "version": "1"})]
        self.never = {"openssl": "security"}
        self.sim = {"libx": {"drags": ["plugin"], "needed": ["app"], "set": {"libx": "2", "plugin": "1"}, "disk": 0},
                    "web": None}
        by = {i["object"]["package"]: i for i in self.plan()["items"]}
        self.assertFalse(by["openssl"]["available"])
        self.assertFalse(by["web"]["available"])              # that version is gone
        self.assertTrue(by["libx"]["available"])
        self.assertTrue(any("necesitan: app" in w for w in by["libx"]["warnings"]), by["libx"]["warnings"])
        self.assertTrue(any("llevaría: plugin" in w for w in by["libx"]["warnings"]), by["libx"]["warnings"])
        self.assertEqual(by["libx"]["transaction"], {"libx": "2", "plugin": "1"})

    def test_the_package_guards_read_the_package_manager(self):
        never = REAL_PKG_NEVER
        for name in ("openssh-server", "sudo", "systemd", "arx"):
            self.assertIsNotNone(never({"op": "remove", "package": name}), name)
        with mock.patch.object(revert, "_pkg_kind", return_value="deb"):
            with mock.patch.object(revert, "_run", return_value=(True, "yes required no")):
                self.assertIsNotNone(never({"op": "remove", "package": "base-files"}))     # Essential
            with mock.patch.object(revert, "_run", return_value=(True, "no important no")):
                self.assertIsNotNone(never({"op": "remove", "package": "apt"}))            # Priority important
            with mock.patch.object(revert, "_run", return_value=(True, "no optional no")):
                self.assertIsNone(never({"op": "remove", "package": "miner"}))
                with mock.patch.object(revert, "_from_security_deb", return_value=True):
                    self.assertIsNotNone(never({"op": "install_version", "package": "openssl", "version": "1"}))
                    self.assertIsNone(never({"op": "remove", "package": "openssl"}))
        with mock.patch.object(revert, "_pkg_kind", return_value="rpm"), \
                mock.patch.object(revert, "_dnf_protected", return_value={"glibc"}):
            self.assertIsNotNone(never({"op": "remove", "package": "glibc"}))

    def test_a_security_version_by_apt_policy(self):
        out = ("openssl:\n  Installed: 3.0.2-0ubuntu1.15\n  Candidate: 3.0.2-0ubuntu1.15\n  Version table:\n"
               " *** 3.0.2-0ubuntu1.15 500\n        500 http://archive.ubuntu.com/ubuntu jammy-security/main amd64 "
               "Packages\n        100 /var/lib/dpkg/status\n     3.0.2-0ubuntu1 500\n        500 "
               "http://archive.ubuntu.com/ubuntu jammy/main amd64 Packages\n")
        with mock.patch.object(revert, "_run", return_value=(True, out)):
            self.assertTrue(revert._from_security_deb("openssl"))
        with mock.patch.object(revert, "_run", return_value=(True, out.replace("jammy-security", "jammy-updates"))):
            self.assertFalse(revert._from_security_deb("openssl"))

    def test_a_package_s_file_arx_s_own_and_a_missing_copy_are_said(self):
        self.log = [act(1, "file_write", {"path": "/usr/lib/x.so"}, {"op": "restore", "path": "/usr/lib/x.so",
                                                                       "blob": "f" * 64}),
                    act(2, "file_create", {"path": "/etc/y"}, {"op": "quarantine", "path": "/etc/y"}, arx=True),
                    act(3, "file_write", {"path": "/etc/z"}, {"op": "restore", "path": "/etc/z", "blob": None})]
        items = {i["object"]["path"]: i for i in self.plan()["items"]}
        self.assertTrue(any("instaló un paquete" in w for w in items["/usr/lib/x.so"]["warnings"]))
        self.assertTrue(any("propio Arx" in w for w in items["/etc/y"]["warnings"]))
        self.assertFalse(items["/etc/z"]["available"])

    def test_an_access_unit_and_what_needs_a_unit_are_said(self):
        self.log = [act(1, "service_enable", {"unit": "ssh.service"}, {"op": "disable", "unit": "ssh.service"})]
        with mock.patch.object(revert, "_reverse_deps", return_value=["web.service"]):
            it = self.plan()["items"][0]
        self.assertFalse(it["default"])
        self.assertTrue(any("se entra" in w for w in it["warnings"]))
        self.assertTrue(any("web.service" in w for w in it["warnings"]))

    def test_what_could_leave_nobody_who_administers_needs_accept_lockout(self):
        self.log = [act(1, "sudo_change", {"path": "/etc/sudoers.d/x"}, {"op": "restore", "path": "/etc/sudoers.d/x",
                                                                           "blob": "b" * 64})]
        pl = self.plan()      # sudoers: what decides who gets in, cannot be computed ahead (K2)
        it = pl["items"][0]
        self.assertEqual(it["danger"], "last_admin")
        _todo, problems = revert.chosen(pl, ["a1"], accept_system=True)
        self.assertTrue(problems)
        todo, problems = revert.chosen(pl, ["a1"], accept_system=True, accept_lockout=True)
        self.assertEqual((len(todo), problems), (1, []))

    def test_others_and_system_need_their_flag(self):
        self.log = [act(1, "group_add", {"account": "alice", "group": "docker"},
                        {"op": "group_remove", "account": "alice", "group": "docker"}),
                    act(2, "package_install", {"package": "miner", "version": "1"}, {"op": "remove", "package": "miner"})]
        pl = self.plan()
        self.assertEqual(len(revert.chosen(pl, ["a1", "a2"])[1]), 2)
        todo, problems = revert.chosen(pl, ["a1", "a2"], accept_others=True, accept_system=True)
        self.assertEqual((len(todo), problems), (2, []))

    def test_a_changed_password_is_locked_since_the_one_before_is_not_kept(self):
        self.log = [act(1, "password_change", {"account": "ana"}, None)]
        it = self.plan()["items"][0]
        self.assertEqual((it["undo"]["op"], it["undo"]["account"]), ("lock_account", "ana"))
        self.assertIn("nueva", it["text"])

    def test_what_was_reverted_is_not_listed_again(self):
        self.log = [act(7, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"})]
        revert._save({"mallory": {"items": [{"id": "a7", "ok": True}]}})
        self.assertEqual(self.plan()["items"], [])


# ── doing it (R3, R4, R5) ────────────────────────────────────────────────────
class Applying(Isolated):
    def setUp(self):
        super().setUp()
        self.calls = []
        kept = quarantine.Kept("/v/q-1-x")
        for p in (mock.patch.object(quarantine, "quarantine_file", side_effect=lambda p, **k: self.calls.append(
                      ("quarantine", p, k.get("remove", True))) or kept),
                  mock.patch.object(quarantine, "restore_quarantined", return_value="restaurado"),
                  mock.patch.object(actionlog, "note_arx"),
                  mock.patch("os.path.lexists", side_effect=lambda p: str(p).startswith("/etc/"))):
            p.start()
            self.addCleanup(p.stop)
        from arx.modules.response import intents
        for tool in ("file_restore", "key_line", "unit_state", "pkg_revert", "gpasswd_back", "account_entry",
                     "port_stop", "ctr_state"):
            p = mock.patch.object(actuators.REGISTRY[tool], "apply",
                                  side_effect=lambda rv, t=tool: self.calls.append(
                                      (t, len(intents._load_intents()))) or True)
            p.start()
            self.addCleanup(p.stop)

    def apply_all(self, pl, **k):
        todo, problems = revert.chosen(pl, [i["id"] for i in pl["items"] if i["available"]], True, True, True)
        self.assertEqual(problems, [])
        with mock.patch.object(revert, "_run", return_value=(True, "")), \
                mock.patch.object(revert, "_pkg_version", return_value="1"):
            return revert.apply(pl, todo, "mauricio", now=T0 + 2000)

    def test_each_step_writes_ahead_keeps_a_copy_and_goes_to_arx_undo(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"}),
                    act(2, "file_write", {"path": "/etc/cron.d/x"}, {"op": "restore", "path": "/etc/cron.d/x",
                                                                       "blob": "a" * 64}),
                    act(3, "service_create", {"unit": "x.service", "path": "/etc/systemd/system/x.service"},
                        {"op": "disable_quarantine", "unit": "x.service", "path": "/etc/systemd/system/x.service"}),
                    act(4, "package_install", {"package": "miner", "version": "1"},
                        {"op": "remove", "package": "miner"}),
                    act(5, "port_open", {"port": 4444}, {"op": "stop_and_block", "port": 4444, "pid": 99}),
                    act(6, "container_start", {"id": "a" * 64}, {"op": "stop_container", "id": "a" * 64})]
        rep = self.apply_all(self.plan())
        self.assertTrue(all(d["ok"] for d in rep["done"]), rep)
        acted = [c for c in self.calls if c[0] in ("file_restore", "unit_state", "pkg_revert", "port_stop", "ctr_state")]
        self.assertEqual(len(acted), 5)
        self.assertTrue(all(n >= 1 for _t, n in acted))          # its intention was on the disk before it acted
        self.assertIn(("quarantine", "/etc/cron.d/x", False), self.calls)      # the forensic copy, kept in place
        self.assertGreaterEqual(len(blocking.undoable()), 5)
        self.assertEqual(self.recorded[-1]["kind"], "account_reverted")

    def test_without_its_copy_or_room_on_the_disk_a_step_is_not_done(self):
        self.log = [act(1, "file_write", {"path": "/etc/cron.d/x"}, {"op": "restore", "path": "/etc/cron.d/x",
                                                                       "blob": "a" * 64})]
        pl = self.plan()
        with mock.patch.object(quarantine, "quarantine_file", return_value=None):
            rep = self.apply_all(pl)
        self.assertFalse(rep["done"][0]["ok"])
        self.assertNotIn("file_restore", [c[0] for c in self.calls])
        with mock.patch.object(revert, "_free", return_value=1):
            rep = self.apply_all(self.plan())
        self.assertFalse(rep["done"][0]["ok"])

    def test_checked_right_before_also_when_chosen_by_hand(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"}, sure="weak")]
        pl = self.plan()
        self.tokens = {"a1": "changed"}
        rep = self.apply_all(pl)
        self.assertFalse(rep["done"][0]["ok"])
        self.assertNotIn(("quarantine", "/tmp/m", True), self.calls)

    def test_the_intention_comes_before_each_step(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"})]
        pl = self.plan()
        seen = []

        def die(name, item, stamp, by):
            seen.append([x["ok"] for x in revert.load()["mallory"]["items"]])
            raise SystemExit
        with mock.patch.object(revert, "_apply_one", side_effect=die):
            with self.assertRaises(SystemExit):
                revert.apply(pl, revert.chosen(pl, None)[0], "m", now=T0)
        self.assertEqual(seen, [[None]])

    def test_sudoers_put_back_only_if_sudo_parses(self):
        self.log = [act(1, "sudo_change", {"path": "/etc/sudoers.d/x"}, {"op": "restore", "path": "/etc/sudoers.d/x",
                                                                           "blob": "a" * 64})]
        pl = self.plan()
        todo, _ = revert.chosen(pl, ["a1"], accept_system=True, accept_lockout=True)
        with mock.patch.object(revert, "_run", return_value=(False, "parse error")), \
                mock.patch("arx.runcmd.tool", return_value="/usr/sbin/visudo"), \
                mock.patch.object(actuators.REGISTRY["file_restore"], "revert", return_value="ok") as back:
            rep = revert.apply(pl, todo, "m", now=T0)
        self.assertFalse(rep["done"][0]["ok"])
        back.assert_called_once()

    def test_the_last_way_in_only_by_name_and_then_said(self):
        self.log = [act(1, "sudo_change", {"path": "/etc/sudoers.d/x"}, {"op": "restore", "path": "/etc/sudoers.d/x",
                                                                           "blob": "a" * 64})]
        if True:
            pl = self.plan()
            item = dict(pl["items"][0])        # chosen without --accept-lockout (forced past chosen())
            with mock.patch.object(revert, "_run", return_value=(True, "")):
                rep = revert.apply(pl, [item], "m", now=T0)
            self.assertFalse(rep["done"][0]["ok"])
            todo, _ = revert.chosen(pl, ["a1"], accept_system=True, accept_lockout=True)
            self.doors = []
            with mock.patch.object(revert, "_run", return_value=(True, "")):
                rep = revert.apply(pl, todo, "m", now=T0)
        self.assertTrue(rep["done"][0]["ok"])
        self.assertIn("aceptado", rep["done"][0]["done"])

    def test_undo_keeps_what_could_not_be_put_back_and_settles_a_cut(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"}),
                    act(2, "file_create", {"path": "/tmp/n"}, {"op": "quarantine", "path": "/tmp/n"})]
        pl = self.plan()
        revert.apply(pl, revert.chosen(pl, None)[0], "m", now=T0)
        d = revert.load()
        d["mallory"]["items"].append({"id": "a9", "ok": None, "undo": [], "stamp": "x"})   # started, never closed
        revert._save(d)
        with mock.patch.object(quarantine, "restore_quarantined", side_effect=["restaurado", "no"]):
            out = dict((i, ok) for i, ok, _m in revert.undo_all("mallory", "m"))
        self.assertTrue(out["a9"])                         # it had not been done (no block, no intention)
        self.assertEqual(sorted(v for k, v in out.items() if k != "a9"), [False, True])
        self.assertEqual(len(revert.load()["mallory"]["items"]), 1)


class Tools(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(os.path.join(self.d, "state"), mode=0o700)

    def test_a_file_back_from_the_vault_and_forward_again(self):
        f = Path(self.d, "cron")
        f.write_bytes(b"new\n")
        os.chmod(f, 0o640)
        old = b"old\n"
        sha = actionlog.keep_blob(old)
        a = actuators.REGISTRY["file_restore"]
        rv = {"path": str(f), "blob": sha, "sha256": hashlib.sha256(old).hexdigest()}
        self.assertTrue(a.apply(rv))
        self.assertEqual((f.read_bytes(), os.stat(f).st_mode & 0o777), (old, 0o640))
        self.assertTrue(a.applied({}, rv)[0])
        self.assertIsNotNone(a.revert(rv))
        self.assertEqual(f.read_bytes(), b"new\n")

    def test_put_back_only_over_what_the_plan_saw_and_undone_only_over_what_it_left(self):
        f = Path(self.d, "cron")
        f.write_bytes(b"new\n")
        sha_new = hashlib.sha256(b"new\n").hexdigest()
        old = actionlog.keep_blob(b"old\n")
        a = actuators.REGISTRY["file_restore"]
        rv = {"path": str(f), "blob": old, "sha256": hashlib.sha256(b"old\n").hexdigest(), "expect_now": "0" * 64}
        self.assertFalse(a.apply(rv))                       # it is not what the plan saw
        self.assertEqual(f.read_bytes(), b"new\n")
        rv["expect_now"] = sha_new
        self.assertTrue(a.apply(rv))
        f.write_bytes(b"someone else\n")                     # changed after the revert
        msg = a.revert(rv)
        self.assertIn("no lo pisa", msg)
        self.assertEqual(f.read_bytes(), b"someone else\n")

    def test_a_write_in_between_is_seen_by_the_same_descriptor(self):
        f = Path(self.d, "cron")
        f.write_bytes(b"now\n")
        real_fsync = os.fsync
        hit = {"n": 0}

        def writer_in_between(fd):
            if hit["n"] == 0:
                hit["n"] += 1
                with open(f, "r+b") as h:     # same inode, other content, right before the rename
                    h.write(b"OTHER")
            return real_fsync(fd)
        with mock.patch("os.fsync", side_effect=writer_in_between):
            ok = actuators._write_over(str(f), b"put\n", os.stat(f), expect_sha=hashlib.sha256(b"now\n").hexdigest())
        self.assertFalse(ok)
        self.assertEqual(f.read_bytes()[:5], b"OTHER")

    def test_a_package_undo_puts_back_the_whole_transaction(self):
        runs = []
        with mock.patch.object(revert, "_pkg_kind", return_value="deb"), \
                mock.patch.object(revert, "_pkg_version", side_effect=lambda p: {"newdep": "5"}.get(p)), \
                mock.patch("arx.runcmd.run", side_effect=lambda argv, **k: runs.append(argv) or
                           mock.Mock(returncode=0)):
            msg = actuators.REGISTRY["pkg_revert"].revert({"op": "remove", "package": "miner", "before": "1",
                                                           "set": {"miner": "1", "plugin": "2", "newdep": None}})
        self.assertIsNotNone(msg)
        flat = [" ".join(r) for r in runs]
        self.assertTrue(any("miner=1" in x for x in flat))
        self.assertTrue(any("plugin=2" in x for x in flat))
        self.assertTrue(any(x.endswith("remove newdep") for x in flat))

    def test_arx_s_own_write_is_that_write_only(self):
        """R6: «Arx did it» only while the file is what Arx left; a later write by someone else is not Arx's."""
        actionlog._arx_did.clear()
        actionlog.note_arx("/etc/cron.d/x", now=T0, sha="a" * 64)
        self.assertTrue(actionlog._arx_wrote("/etc/cron.d/x", T0 - 1, None, {"sha": "a" * 64}))
        self.assertFalse(actionlog._arx_wrote("/etc/cron.d/x", T0 - 1, None, {"sha": "b" * 64}))
        actionlog.note_arx("/tmp/m", now=T0, sha=None)
        self.assertTrue(actionlog._arx_wrote("/tmp/m", T0 - 1, None, None))
        self.assertFalse(actionlog._arx_wrote("/tmp/m", T0 - 1, None, {"sha": "c" * 64}))

    def test_never_through_a_link(self):
        target = Path(self.d, "shadow-like")
        target.write_bytes(b"keep\n")
        link = Path(self.d, "cron")
        os.symlink(target, link)
        sha = actionlog.keep_blob(b"evil\n")
        self.assertFalse(actuators.REGISTRY["file_restore"].apply({"path": str(link), "blob": sha}))
        self.assertEqual(target.read_bytes(), b"keep\n")
        self.assertFalse(actuators._write_over(str(link), b"x", None))
        self.assertEqual(target.read_bytes(), b"keep\n")
        self.assertTrue(os.path.islink(link))                # nor is the link replaced

    def test_a_copy_that_is_not_what_was_kept_is_not_put(self):
        f = Path(self.d, "cron")
        f.write_bytes(b"now\n")
        sha = actionlog.keep_blob(b"old\n")
        self.assertFalse(actuators.REGISTRY["file_restore"].apply({"path": str(f), "blob": sha, "sha256": "0" * 64}))
        self.assertEqual(f.read_bytes(), b"now\n")

    def test_a_key_line_out_and_back(self):
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x"
        other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK9wYVv9wGqk4xVuXqzDdQ7xV9tuOo2b5o1j8bm7qXk3 y"
        f = Path(self.d, "authorized_keys")
        f.write_text(other + "\n" + key + "\n")
        fp = next(iter(actionlog._key_fps(key.encode())))
        a = actuators.REGISTRY["key_line"]
        rv = {"path": str(f), "fingerprint": fp, "add": False}
        self.assertTrue(a.apply(rv))
        self.assertNotIn("AAAAIOMq", f.read_text())
        self.assertIn("AAAAIK9w", f.read_text())
        self.assertIsNotNone(a.revert(rv))
        self.assertIn("AAAAIOMq", f.read_text())

    def test_units_packages_and_accounts_only_within_their_bounds(self):
        u = actuators.REGISTRY["unit_state"]
        with mock.patch("arx.runcmd.tool", return_value="/usr/bin/systemctl"), \
                mock.patch("arx.runcmd.run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(u.apply({"unit": "x.service", "verb": "disable", "now": True}))
            self.assertEqual(run.call_args.args[0], ["systemctl", "disable", "--now", "x.service"])
            self.assertFalse(u.apply({"unit": "arx.service", "verb": "disable"}))
            self.assertFalse(u.apply({"unit": "x.service", "verb": "kill"}))
        with mock.patch.object(revert, "_pkg_kind", return_value="deb"):
            self.assertEqual(revert._pkg_argv({"op": "remove", "package": "miner"}, True)[-3:], ["-s", "remove", "miner"])
            self.assertIn("web=1.0", revert._pkg_argv({"op": "install_version", "package": "web", "version": "1.0"}, False))
            self.assertIsNone(revert._pkg_argv({"op": "remove", "package": "-oops"}, False))
        with mock.patch.object(revert, "_pkg_kind", return_value="rpm"):
            self.assertEqual(revert._pkg_argv({"op": "install_version", "package": "web", "version": "1.0"}, False)[-2:],
                             ["downgrade", "web-1.0"])
        e = actuators.REGISTRY["account_entry"]
        self.assertFalse(e._ok({"account": "root", "entry": [0, 0, "/root", "/bin/bash"]}))
        self.assertFalse(e._ok({"account": "root", "entry": [1003, 1003, "/root", "/bin/bash"]}))
        self.assertFalse(e._ok({"account": "x", "entry": [0, 0, "/root", "/bin/bash"]}))
        self.assertTrue(e._ok({"account": "x", "entry": [1003, 1003, "/home/x", "/bin/bash"]}))


class Command(Isolated):
    def run_cli(self, *a, **k):
        out = io.StringIO()
        with mock.patch.object(revert, "_is_root", return_value=True), redirect_stdout(out):
            rc = revert.cli(*a, **k)
        return rc, out.getvalue()

    def test_the_list_changes_nothing_and_apply_needs_an_arx_account(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"})]
        with mock.patch.object(revert, "apply") as ap:
            rc, out = self.run_cli("mallory", cfg={})
            self.assertEqual(rc, 0)
            self.assertIn("[x] a1", out)
            ap.assert_not_called()
            rc, _ = self.run_cli("mallory", do_apply=True, yes=True, authorize=lambda p, a: None, cfg={})
            self.assertEqual(rc, 1)
            ap.assert_not_called()

    def test_double_approval_needs_another_account(self):
        self.log = [act(1, "package_install", {"package": "miner", "version": "1"}, {"op": "remove", "package": "miner"})]
        cfg = {"revert": {"double_approval": True}}
        with mock.patch.object(revert, "apply") as ap:
            rc, out = self.run_cli("mallory", do_apply=True, yes=True, items="a1", accept_system=True,
                                   authorize=lambda p, a: "ana", cfg=cfg)
        self.assertEqual(rc, 1)
        ap.assert_not_called()
        self.assertIn("segunda cuenta", out)


if __name__ == "__main__":
    unittest.main()


# ── rev-013 cierre: K1-K4, the two lows and the mutants that lived ──────────
class ClosingK(Isolated):
    def _file(self, data=b"now\n", mode=0o644):
        p = os.path.join(self.d, "f.conf")
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        return p

    def test_k1_what_undoes_it_is_in_the_intention_before_the_step(self):
        p = self._file()
        seen = []
        from arx.modules.response import policy
        real = policy._intend_block
        with mock.patch.object(policy, "_intend_block", side_effect=lambda f, rv: seen.append(dict(rv)) or real(f, rv)), \
                mock.patch.object(actionlog, "keep_blob", return_value="n" * 64):
            item = {"id": "a1", "text": "t", "undo": {"op": "restore", "path": p, "blob": "b" * 64}, "object": {}}
            revert._ahead("mallory", item, "20270101T000000Z", "m",
                          {"tool": "file_restore", "path": p, "blob": "b" * 64}, lambda: False)
        self.assertEqual(seen[0].get("now_blob"), "n" * 64)
        for tool in ("file_restore", "key_line", "unit_state", "port_stop"):
            self.assertTrue(actuators.REGISTRY[tool].persistent, tool)

    def test_k1_the_key_lines_that_go_are_known_before(self):
        p = os.path.join(self.d, "ak")
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x"
        with open(p, "w", encoding="utf-8") as f:
            f.write(key + "\n")
        from arx.modules import cfgsem
        fp = cfgsem.authorized_keys(key).canon[0][2]
        rv = {"tool": "key_line", "path": p, "fingerprint": fp}
        self.assertTrue(actuators.REGISTRY["key_line"].prepare(rv))
        self.assertEqual(rv["removed"], [key])

    def test_k1_a_move_to_the_vault_cut_in_the_middle_is_found_and_put_back(self):
        d = revert.load()
        d["mallory"] = {"items": [{"id": "a1", "text": "t", "ok": None, "undo": [], "stamp": "20270101T000000Z",
                                   "op": "quarantine", "path": "/tmp/m"}]}
        revert._save(d)
        q = [{"id": "q1", "origin": "/tmp/m", "at": "2027-01-01T00:00:05+00:00"}]
        with mock.patch.object(quarantine, "list_quarantine", return_value=q), \
                mock.patch.object(quarantine, "restore_quarantined", return_value="restaurado") as back, \
                mock.patch("arx.modules.response.intents.reconcile_intents"):
            out = revert.undo_all("mallory", "m")
        back.assert_called_once_with("q1")
        self.assertTrue(out[0][1])

    def test_k1_a_pending_intention_is_not_taken_as_done(self):
        from arx.modules.response import intents
        it = {"id": "a1", "stamp": "20270101T000000Z"}
        pend = [{"finding": {"fp_key": "revert|mallory|20270101T000000Z|a1"}}]
        with mock.patch.object(intents, "reconcile_intents"), mock.patch.object(intents, "_load_intents",
                                                                                return_value=pend):
            ok, _msg = revert._settle_cut("mallory", it, "m")
        self.assertIsNone(ok)

    def test_k1_an_undo_that_did_nothing_is_never_a_lift(self):
        blocking._save_blocks([{"fp": "x" * 40, "detail": "d", "revert": {"tool": "file_restore", "path": "/nope"}}])
        with mock.patch("arx.modules.response._base._is_linux_root", return_value=True), \
                mock.patch.object(actuators, "_apply_revert", return_value=None):
            ok, _msg = blocking.unblock("x" * 40, exact=True)
        self.assertFalse(ok)
        self.assertEqual(len(blocking._load_blocks()), 1)

    def test_k4_owner_and_mode_of_before_and_never_set_uid(self):
        p = self._file(mode=0o4777)
        rv = {"tool": "file_restore", "path": p, "blob": "b" * 64, "mode": 0o104755, "uid": os.getuid(),
              "gid": os.getgid()}
        with mock.patch.object(actionlog, "blob", return_value=b"before\n"), \
                mock.patch.object(actionlog, "keep_blob", return_value="n" * 64):
            self.assertTrue(actuators.REGISTRY["file_restore"].apply(rv))
        self.assertEqual(os.stat(p).st_mode & 0o7777, 0o0755)
        self.assertTrue(rv["stripped"] & 0o4000)
        rv2 = {"tool": "file_restore", "path": p, "blob": "b" * 64}
        os.chmod(p, 0o666)
        with mock.patch.object(actionlog, "blob", return_value=b"again\n"), \
                mock.patch.object(actionlog, "keep_blob", return_value="m" * 64):
            self.assertTrue(actuators.REGISTRY["file_restore"].apply(rv2))
        self.assertEqual(os.stat(p).st_mode & 0o7777, 0o644)      # without a mode of before: never writable by others

    def test_k3_what_arx_wrote_is_known_from_another_process(self):
        p = self._file()
        actionlog.note_arx(p, sha="s1")
        actionlog._arx_did.clear()        # the guardian is another process: only the state file is shared
        st = os.lstat(p)
        self.assertTrue(actionlog._arx_wrote(p, 0, after={"sha": "s1", "mode": st.st_mode}))
        self.assertFalse(actionlog._arx_wrote(p, 0, after={"sha": "s1", "mode": st.st_mode | 0o002}))
        self.assertFalse(actionlog._arx_wrote(p, 0, after={"sha": "other"}))

    def test_the_quarantine_notes_that_nothing_was_left(self):
        p = self._file()
        with mock.patch.object(actionlog, "note_arx") as note:
            quarantine.quarantine_file(p, restorable=True, persistence=True)
        self.assertTrue(note.called)
        self.assertIsNone(note.call_args.kwargs.get("sha", "?"))


class ClosingK2(Isolated):
    def test_what_the_steps_do_to_the_ways_in(self):
        self.admins = {"alice"}
        eff = revert._access_effect
        self.assertEqual(eff({"op": "restore"}, "/etc/ssh/sshd_config"), "unknown")
        self.assertEqual(eff({"op": "quarantine"}, "/etc/sudoers.d/x"), "unknown")
        self.assertEqual(eff({"op": "disable", "unit": "ssh.service"}, ""), {"units_off": {"ssh.service"}})
        self.assertEqual(eff({"op": "disable", "unit": "wg-quick@wg0.service"}, ""), "unknown")
        self.assertEqual(eff({"op": "stop_and_block", "port": 22}, ""), "unknown")
        self.assertIsNone(eff({"op": "remove_key", "path": "/home/mallory/.ssh/authorized_keys"},
                              "/home/mallory/.ssh/authorized_keys"))     # mallory does not administer
        self.assertEqual(eff({"op": "remove_key", "path": "/home/alice/.ssh/authorized_keys", "fingerprint": "nope"},
                             "/home/alice/.ssh/authorized_keys"), "unknown")   # cannot be found: cannot be computed
        self.assertEqual(eff({"op": "group_remove", "account": "alice", "group": "sudo"}, ""),
                         {"groups_removed": {("alice", "sudo")}})
        self.assertIsNone(eff({"op": "quarantine"}, "/tmp/m"))

    def test_the_real_guard_of_one_step(self):
        self.admins = {"alice"}
        u = {"op": "group_remove", "account": "alice", "group": "sudo"}
        self.assertFalse(revert._would_leave_no_admin(u, "mallory"))
        self.lockout = True
        self.assertTrue(revert._would_leave_no_admin(u, "mallory"))
        self.assertTrue(revert._would_leave_no_admin({"op": "restore"}, "mallory", "/etc/pam.d/sshd"))
        self.assertFalse(revert._would_leave_no_admin({"op": "quarantine"}, "mallory", "/tmp/m"))

    def test_the_whole_plan_together(self):
        self.admins = {"alice", "bob"}
        self.log = [act(1, "group_add", {"account": "alice", "group": "sudo"},
                        {"op": "group_remove", "account": "alice", "group": "sudo"}),
                    act(2, "group_add", {"account": "bob", "group": "sudo"},
                        {"op": "group_remove", "account": "bob", "group": "sudo"})]
        together = lambda n, after, since=None: len(after.get("groups_removed") or ()) >= 2   # noqa: E731
        with mock.patch.object(revert, "_leaves_nobody", side_effect=together):
            pl = revert.plan("mallory", now=T0 + 1000)
            ids = [i["id"] for i in pl["items"]]
            _todo, problems = revert.chosen(pl, ids, accept_others=True)
            self.assertTrue(any("juntos" in p for p in problems), problems)
            rep = revert.apply(pl, [dict(i, accepted=False) for i in pl["items"]], "m", now=T0)
        self.assertFalse(any(d["ok"] for d in rep["done"]))


class ClosingPackages(unittest.TestCase):
    def test_a_version_no_longer_in_any_index_is_never_taken_back(self):
        out = ("miner:\n  Installed: 1.2\n  Candidate: 1.2\n  Version table:\n *** 1.2 100\n"
               "        100 /var/lib/dpkg/status\n     1.1 500\n        500 http://deb.debian.org trixie/main\n")
        with mock.patch.object(revert, "_run", return_value=(True, out)):
            self.assertTrue(revert._from_security_deb("miner"))

    def test_dnf_conf_protected_packages_count(self):
        conf = "[main]\nprotected_packages=glibc, bash\n[other]\nprotected_packages=nope\n"
        real_open = open

        def fake(path, *a, **k):
            if path == "/etc/dnf/dnf.conf":
                return io.StringIO(conf)
            return real_open(path, *a, **k)
        with mock.patch("builtins.open", side_effect=fake), mock.patch("glob.glob", return_value=[]):
            got = revert._dnf_protected()
        self.assertTrue({"glibc", "bash"} <= got)
        self.assertNotIn("nope", got)

    def test_simulate_says_what_needs_the_package(self):
        sim = "Remv miner [1.2]\nRemv miner-plugin [1.2]\nAfter this operation, 2,048 kB of additional disk space will be used.\n"
        rd = "miner\nReverse Depends:\n  miner-gui\n  |miner-cli\n"

        def run(argv, timeout=0):
            return (True, rd) if "rdepends" in argv else (True, sim)
        with mock.patch.object(revert, "_run", side_effect=run), mock.patch.object(revert, "_pkg_kind",
                                                                                     return_value="deb"), \
                mock.patch.object(revert, "_pkg_argv", return_value=["apt-get", "-s", "remove", "miner"]), \
                mock.patch("arx.modules.pkgdb.installed_versions", return_value=[("miner", "1.2")]):
            got = revert._simulate({"op": "remove", "package": "miner"})
        self.assertEqual(got["needed"], ["miner-cli", "miner-gui"])
        self.assertEqual(got["drags"], ["miner-plugin"])
        self.assertEqual(got["disk"], 2048 << 10)

    def test_no_room_for_the_package_manager_no_step(self):
        item = {"id": "a1", "text": "t", "undo": {"op": "remove", "package": "miner"}, "object": {}, "disk": 1 << 20}
        with mock.patch.object(revert, "_state_token", return_value=None), \
                mock.patch.object(revert, "_free", side_effect=lambda p: (1 << 40) if p != "/" else (100 << 20)):
            res = revert._apply_one("mallory", {**item, "seen": None}, "s", "m")
        self.assertFalse(res["ok"])
        self.assertIn("sitio", res["done"])


class TheRealLeavesNobody(unittest.TestCase):
    """_leaves_nobody runs doors itself (no double): nothing to leave is nothing; a doors that fails leaves nobody."""

    def test_it(self):
        from arx.modules import contain, doors
        from arx.modules.response import accounts_lock
        self.assertFalse(revert._leaves_nobody("mallory", {}))
        with mock.patch.object(accounts_lock, "_admin_accounts", return_value={"alice"}), \
                mock.patch.object(contain, "_incident_start", return_value=1.0), \
                mock.patch.object(doors, "context", lambda s: {}):
            with mock.patch.object(doors, "admins_with_door", side_effect=RuntimeError):
                self.assertTrue(revert._leaves_nobody("mallory", {"locked": {"alice"}}))
            seen = {}
            with mock.patch.object(doors, "admins_with_door", side_effect=lambda **kw: seen.update(kw) or
                                   [{"user": "alice", "state": "yes"}]):
                self.assertFalse(revert._leaves_nobody("mallory", {"locked": {"bob"}}))
            self.assertEqual((seen["after"], seen["fresh"], seen["since"]), ({"locked": {"bob"}}, True, 1.0))
            with mock.patch.object(doors, "admins_with_door", return_value=[{"user": "alice", "state": "unknown"}]):
                self.assertTrue(revert._leaves_nobody("mallory", {"locked": {"bob"}}))


class ClosingMore(unittest.TestCase):
    def test_a_port_is_its_own_only_by_its_own_euid(self):
        import types
        it = {"undo": {"op": "stop_and_block", "port": 4444}, "object": {}, "last": {"who": {"euid": 0}}}
        with mock.patch("pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=1002, pw_dir="/home/mallory")):
            self.assertEqual(revert._scope(it, "mallory")[0], "system")
            it["last"]["who"]["euid"] = 1002
            self.assertEqual(revert._scope(it, "mallory")[0], "own")

    def test_k4_the_owner_of_before_is_what_is_left(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "f")
        with open(p, "wb") as f:
            f.write(b"x")
        rv = {"tool": "file_restore", "path": p, "blob": "b" * 64, "uid": 12345, "gid": 23456, "mode": 0o100640}
        with mock.patch.object(actionlog, "blob", return_value=b"y"), \
                mock.patch.object(actionlog, "keep_blob", return_value="n" * 64):
            self.assertTrue(actuators.REGISTRY["file_restore"].prepare(rv))
        self.assertEqual((rv["left_owner"], rv["left_mode"] & 0o7777), ([12345, 23456], 0o640))
        self.assertEqual(rv["now_owner"], [os.stat(p).st_uid, os.stat(p).st_gid])


class ClosingTogether(Isolated):
    """K2, the mutants that lived: what is marked and what is applied, looked at together."""

    def _two_own(self):
        self.admins = {"mallory"}
        self.log = [act(1, "group_add", {"account": "mallory", "group": "sudo"},
                        {"op": "group_remove", "account": "mallory", "group": "sudo"}),
                    act(2, "group_add", {"account": "mallory", "group": "wheel"},
                        {"op": "group_remove", "account": "mallory", "group": "wheel"})]

    def test_the_marked_items_together(self):
        self._two_own()
        both = lambda n, after, since=None: len(after.get("groups_removed") or ()) >= 2  # noqa: E731
        pl = self.plan()
        self.assertEqual(sum(1 for i in pl["items"] if i["default"]), 2)   # each alone, nothing to fear
        with mock.patch.object(revert, "_leaves_nobody", side_effect=both):
            pl = self.plan()
        self.assertEqual([i["id"] for i in pl["items"] if i["default"]], [])
        self.assertTrue(all(i["danger"] == "last_admin" for i in pl["items"]))

    def test_the_applied_items_together(self):
        self._two_own()
        pl = self.plan()
        both = lambda n, after, since=None: len(after.get("groups_removed") or ()) >= 2  # noqa: E731
        with mock.patch.object(revert, "_leaves_nobody", side_effect=both), \
                mock.patch.object(actuators.REGISTRY["gpasswd"], "apply", return_value=True) as g, \
                mock.patch("arx.modules.response.accounts_lock._lock_account", return_value=(True, "ok")) as lk:
            rep = revert.apply(pl, [i for i in pl["items"] if i["available"]], "m", now=T0)
        g.assert_not_called()
        lk.assert_not_called()
        self.assertTrue(all("junto" in d["done"] for d in rep["done"]), rep["done"])

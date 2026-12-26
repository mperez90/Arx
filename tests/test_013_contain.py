"""0.1.3 · F3: contain an account (`arx users contain`), after seeing the list, everything reversible.

  · the plan: what each item does, what is not available (root, system accounts, the accounts services run as, an
    address Arx never blocks) and what could lock you out (the last administrator, your own account, your session),
    never in the default choice;
  · applying: each item through what Arx already has (the account lock, the vault, the kernel blocks, the container
    freeze) or the new reversible tools (the user slice frozen, gpasswd, linger), each one in `arx undo`, in order;
    sudoers that would break sudo comes back; observe_only applies nothing;
  · undoing it all; the command; Telegram with the second factor (decision 4).
Runs with:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import json  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import contain  # noqa: E402
from arx.modules.response import accounts_lock, actuators, blocking, freezer, quarantine  # noqa: E402

T0 = 1_800_000_000.0
PW = {"alice": (1001, 1001, "/home/alice", "/bin/bash"), "www-data": (33, 33, "/var/www", "/usr/sbin/nologin"),
      "backup": (34, 34, "/var/backups", "/bin/bash"), "root": (0, 0, "/root", "/bin/bash"),
      "admin": (1000, 1000, "/home/admin", "/bin/bash")}


def fake_pw(name):
    if name not in PW:
        raise KeyError(name)
    uid, gid, home, shell = PW[name]
    return pwd.struct_passwd((name, "x", uid, gid, "", home, shell))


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
        self.recorded = []
        self.services = {}
        self.groups = {"docker": (999, ["alice"]), "sudo": (27, ["alice", "admin"]), "audio": (29, ["alice"])}
        self.keys = [{"path": "/home/alice/.ssh/authorized_keys", "fingerprints": ["SHA256:a", "SHA256:b"]}]
        self.last_admin = False
        self.origins = ["203.0.113.9"]
        self.shared = {}
        self.launched = []
        self.sudo = []
        self.protected = {}
        patches = [
            mock.patch("pwd.getpwnam", side_effect=fake_pw),
            mock.patch("arx.modules.response._base.record", side_effect=lambda e: self.recorded.append(e)),
            mock.patch.object(contain, "_services_of", side_effect=lambda n: self.services.get(n, [])),
            mock.patch("arx.modules.users.read_groups", side_effect=lambda root="", wanted=None: self.groups),
            mock.patch.object(contain, "_key_files", side_effect=lambda acc, notes=None: list(self.keys)
                              if acc["name"] == "alice" else []),
            mock.patch.object(accounts_lock, "_leaves_no_admin", side_effect=lambda u: self.last_admin),
            mock.patch.object(contain, "_last_admin", side_effect=lambda u: self.last_admin),
            mock.patch.object(contain, "_launched", side_effect=lambda n, notes: list(self.launched)),
            mock.patch.object(contain, "_weak_containers", return_value=[]),
            mock.patch.object(contain, "_sudo_says", side_effect=lambda n: list(self.sudo)),
            mock.patch.object(contain, "_sudo_rules_naming", return_value=[]),
            mock.patch.object(contain, "_primary_power", return_value=None),
            mock.patch.object(accounts_lock, "_login_shell", side_effect=lambda u: PW[u][3] == "/bin/bash"),
            mock.patch.object(contain, "_origins_of", side_effect=lambda n, me, now: [
                {"ip": ip, "shared": list(self.shared.get(ip, []))} for ip in self.origins if ip != me.get("ip")]),
            mock.patch("arx.modules.response.policy.protected_reason",
                       side_effect=lambda f, cfg: self.protected.get(f["target"]["ip"])),
            mock.patch.object(contain, "_containers_of", return_value=[]),
            mock.patch.object(contain, "_windows_of", return_value=[]),
            mock.patch.object(contain, "_outside_pids", return_value={}),
            mock.patch.object(contain, "_sudoers_of", return_value=(["/etc/sudoers.d/90-alice"], [])),
            mock.patch.object(contain, "SUDO_TS_DIRS", (os.path.join(self.d, "ts"),)),
            mock.patch.object(contain, "LINGER_DIR", os.path.join(self.d, "linger")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "ts"))
        Path(self.d, "ts", "alice").write_text("")
        os.makedirs(os.path.join(self.d, "linger"))
        Path(self.d, "linger", "alice").write_text("")

    def plan(self, name="alice", me=None):
        return contain.plan(name, {}, me=me or {"user": "admin", "loginuid": 1000, "ip": "198.51.100.1"}, now=T0)

    def ids(self, pl, default_only=False):
        return [i["id"] for i in pl["items"] if not default_only or (i["available"] and i["default"])]


# ── the plan ─────────────────────────────────────────────────────────────────
class Plan(Isolated):
    def test_everything_of_an_ordinary_account_in_order(self):
        pl = self.plan()
        self.assertIsNone(pl["refusal"])
        self.assertEqual(self.ids(pl), ["freeze", "lock", "keys:/home/alice/.ssh/authorized_keys", "group:docker",
                                        "group:sudo", "sudoers:/etc/sudoers.d/90-alice", "sudo_cache",
                                        "origin:203.0.113.9", "linger", "kill"])
        self.assertEqual(self.ids(pl, True)[-1], "linger")    # ending its processes is never by default
        self.assertNotIn("group:audio", self.ids(pl))         # only groups with power

    def test_root_a_system_account_that_cannot_log_in_and_no_account(self):
        for name, want in (("root", "uid 0"), ("www-data", "no puede entrar"), ("nobody", "no hay ninguna cuenta"),
                           ("bad name!", "no es un nombre")):
            with self.subTest(name):
                self.assertIn(want, self.plan(name)["refusal"])

    def test_an_account_services_run_as_is_not_frozen_or_locked(self):
        self.services["alice"] = ["web.service"]
        pl = self.plan()
        by = {i["id"]: i for i in pl["items"]}
        for k in ("freeze", "lock"):
            self.assertFalse(by[k]["available"])
            self.assertIn("web.service", by[k]["why_not"])
        self.assertNotIn("kill", by)
        self.assertNotIn("linger", by)
        self.assertTrue(by["keys:/home/alice/.ssh/authorized_keys"]["available"])

    def test_a_system_account_with_a_shell_keeps_its_processes(self):
        pl = self.plan("backup")
        by = {i["id"]: i for i in pl["items"]}
        self.assertFalse(by["lock"]["available"])
        self.assertIn("uid 34", by["lock"]["why_not"])

    def test_the_last_administrator_is_said_and_never_chosen_by_default(self):
        self.last_admin = True
        pl = self.plan()
        by = {i["id"]: i for i in pl["items"]}
        self.assertEqual(by["lock"]["danger"], "last_admin")
        self.assertEqual(by["group:sudo"]["danger"], "last_admin")
        self.assertEqual(by["keys:/home/alice/.ssh/authorized_keys"]["danger"], "last_admin")
        self.assertEqual(by["sudoers:/etc/sudoers.d/90-alice"]["danger"], "last_admin")
        self.assertEqual(by["freeze"]["danger"], "last_admin")
        self.assertNotIn("lock", self.ids(pl, True))
        self.assertTrue(any("última cuenta" in n for n in pl["notes"]))

    def test_your_own_account_and_your_session(self):
        pl = self.plan(me={"user": "alice", "loginuid": 1001, "ip": None})
        by = {i["id"]: i for i in pl["items"]}
        self.assertEqual(by["freeze"]["danger"], "own_session")
        self.assertEqual(by["lock"]["danger"], "self")
        self.assertEqual(by["keys:/home/alice/.ssh/authorized_keys"]["danger"], "self")
        self.assertEqual(by["sudoers:/etc/sudoers.d/90-alice"]["danger"], "self")
        self.assertEqual(by["kill"]["danger"], "own_session")
        self.assertTrue(any("estás usando" in n for n in pl["notes"]))

    def test_an_address_arx_never_blocks_is_not_available(self):
        self.origins = ["203.0.113.9", "10.0.0.5"]
        self.protected = {"10.0.0.5": "it is a network you trust"}
        by = {i["id"]: i for i in self.plan()["items"]}
        self.assertTrue(by["origin:203.0.113.9"]["available"])
        self.assertFalse(by["origin:10.0.0.5"]["available"])

    def test_the_preview_says_it_all_and_changes_nothing(self):
        self.last_admin = True
        text = contain.preview_text(self.plan())
        self.assertIn("no se ha cambiado nada", text)
        self.assertIn("[ ] lock", text)
        self.assertIn("[ ] linger", text)                # J3: its user services may be its only way in (a VPN)
        self.assertIn("[x] sudo_cache", text)
        self.assertIn("[ ] group:docker", text)          # the last administrator: only what never touches its door
        self.assertIn("--accept-lockout", text)
        self.assertIn("no se puede deshacer", text)
        self.assertEqual(self.recorded, [])


class Choosing(Isolated):
    def test_named_items_and_kinds(self):
        pl = self.plan()
        got, problems = contain.chosen(pl, ["keys", "group", "nothing"])
        self.assertEqual([i["id"] for i in got], ["keys:/home/alice/.ssh/authorized_keys", "group:docker",
                                                  "group:sudo"])
        self.assertTrue(any("nothing" in p for p in problems))

    def test_what_locks_you_out_needs_its_name_and_the_acceptance(self):
        self.last_admin = True
        pl = self.plan()
        self.assertNotIn("lock", [i["id"] for i in contain.chosen(pl, None)[0]])
        got, problems = contain.chosen(pl, ["lock"])
        self.assertTrue(problems)
        got, problems = contain.chosen(pl, ["lock"], accept_lockout=True)
        self.assertEqual(([i["id"] for i in got], problems), (["lock"], []))

    def test_what_is_not_available_cannot_be_named(self):
        self.services["alice"] = ["web.service"]
        got, problems = contain.chosen(self.plan(), ["lock"], accept_lockout=True)
        self.assertEqual(got, [])
        self.assertTrue(problems)


# ── applying ─────────────────────────────────────────────────────────────────
class Applying(Isolated):
    def setUp(self):
        super().setUp()
        self.calls = []
        kept = quarantine.Kept("/var/lib/arx/vault/q-1-authorized_keys")
        kept.how = "moved"
        patches = [
            mock.patch.object(accounts_lock, "_lock_account",
                              side_effect=lambda u, f, allow_uid0=False, allow_last_admin=False:
                              self.calls.append(("lock", u, allow_last_admin)) or (True, "locked")),
            mock.patch.object(quarantine, "quarantine_file",
                              side_effect=lambda p, **k: self.calls.append(("quarantine", p)) or kept),
            mock.patch.object(quarantine, "restore_quarantined",
                              side_effect=lambda q: self.calls.append(("restore", q)) or "restaurado"),
            mock.patch.object(actuators.REGISTRY["user_freeze"], "scopes_of",
                              return_value=["user.slice/user-1001.slice/session-3.scope"]),
            mock.patch.object(actuators.REGISTRY["user_freeze"], "apply",
                              side_effect=lambda rv: self.calls.append(("freeze", rv["uid"])) or True),
            mock.patch.object(actuators.REGISTRY["gpasswd"], "apply",
                              side_effect=lambda rv: self.calls.append(("gpasswd", rv["group"])) or True),
            mock.patch.object(actuators.REGISTRY["linger"], "apply",
                              side_effect=lambda rv: self.calls.append(("linger", rv["user"])) or True),
            mock.patch.object(accounts_lock, "_block_origin",
                              side_effect=lambda ip, u, cfg, **k: self.calls.append(("origin", ip)) or "bloqueada"),
            mock.patch.object(contain, "_run", return_value=(True, "")),
            mock.patch("arx.runcmd.tool", return_value="/usr/sbin/visudo"),
            mock.patch.object(contain, "_refresh_gate", side_effect=lambda: self.calls.append(("gate",))),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_the_default_items_in_order_each_one_undoable(self):
        pl = self.plan()
        items, _p = contain.chosen(pl, None)
        rep = contain.apply(pl, items, "mauricio", {}, now=T0)
        self.assertTrue(all(d["ok"] for d in rep["done"]), rep)
        self.assertEqual([c[0] for c in self.calls], ["freeze", "lock", "quarantine", "gpasswd", "gpasswd",
                                                      "quarantine", "origin", "linger", "gate"])
        self.assertFalse(os.path.exists(os.path.join(self.d, "ts", "alice")))
        tools = sorted(b["revert"]["tool"] for b in blocking._load_blocks())
        self.assertEqual(tools, ["gpasswd", "gpasswd", "linger", "user_freeze"])
        rec = contain.load()["alice"]
        self.assertEqual(rec["by"], "mauricio")
        self.assertIn("quarantine:q-1-authorized_keys", rec["items"][2]["undo"])
        self.assertEqual(self.recorded[-1]["kind"], "account_contained")
        ids = {u["id"] for u in blocking.undoable()}
        self.assertTrue(ids)                                    # in arx undo

    def test_sudoers_that_breaks_sudo_comes_back_at_once(self):
        pl = self.plan()
        with mock.patch.object(contain, "_run", return_value=(False, "parse error")):
            rep = contain.apply(pl, [i for i in pl["items"] if i["kind"] == "sudoers"], "m", {}, now=T0)
        self.assertFalse(rep["done"][0]["ok"])
        self.assertIn(("restore", "q-1-authorized_keys"), self.calls)

    def test_the_last_admin_only_when_accepted(self):
        self.last_admin = True
        pl = self.plan()
        items, _ = contain.chosen(pl, ["lock"], accept_lockout=True)
        contain.apply(pl, items, "m", {}, now=T0)
        self.assertIn(("lock", "alice", True), self.calls)

    def test_one_item_failing_does_not_stop_the_rest(self):
        pl = self.plan()
        with mock.patch.object(actuators.REGISTRY["gpasswd"], "apply", side_effect=OSError("boom")):
            rep = contain.apply(pl, contain.chosen(pl, None)[0], "m", {}, now=T0)
        by = {d["id"]: d["ok"] for d in rep["done"]}
        self.assertFalse(by["group:docker"])
        self.assertTrue(by["linger"])

    def test_undo_all_puts_back_what_is_in_force(self):
        pl = self.plan()
        contain.apply(pl, contain.chosen(pl, ["keys", "group", "lock"])[0], "m", {}, now=T0)
        with mock.patch.object(accounts_lock, "unlock_account", side_effect=lambda u: self.calls.append(("unlock", u))
                               or "usermod -U"), \
                mock.patch.object(actuators, "_apply_revert", side_effect=lambda rv: self.calls.append(
                    ("revert", rv["tool"], rv.get("group"))) or "ok"), \
                mock.patch("arx.modules.response._base._is_linux_root", return_value=True):
            out = contain.undo_all("alice", "m")
        self.assertTrue(all(ok for _i, ok, _m in out), out)
        self.assertIn(("unlock", "alice"), self.calls)
        self.assertIn(("restore", "q-1-authorized_keys"), self.calls)
        self.assertEqual(sorted(c[2] for c in self.calls if c[0] == "revert"), ["docker", "sudo"])
        self.assertEqual(blocking._load_blocks(), [])
        self.assertNotIn("alice", contain.load())
        self.assertEqual(self.recorded[-1]["kind"], "account_released")


# ── the new tools ────────────────────────────────────────────────────────────
class Tools(Isolated):
    def test_only_the_sessions_of_now_freeze_never_the_slice(self):
        fs = os.path.join(self.d, "cg")
        sl = os.path.join(fs, "user.slice", "user-1001.slice")
        for d in ("session-3.scope", "user@1001.service", "session-9.scope"):
            os.makedirs(os.path.join(sl, d))
            Path(sl, d, "cgroup.freeze").write_text("0")
        Path(sl, "cgroup.freeze").write_text("0")
        for other in (("user.slice", "user-0.slice"), ("system.slice",)):
            os.makedirs(os.path.join(fs, *other), exist_ok=True)
            Path(fs, *other, "cgroup.freeze").write_text("0")
        a = actuators.REGISTRY["user_freeze"]
        real = os.stat   # in the real tree cgroup.freeze is root's; here, of whoever runs the test
        with mock.patch.object(freezer, "CGROUP_FS", fs), mock.patch.object(
                os, "stat", side_effect=lambda p, *x, **k: SimpleNamespace(st_uid=0)
                if str(p).startswith(sl) and str(p).endswith("cgroup.freeze") else real(p, *x, **k)):
            scopes = a.scopes_of(1001)
            # never its user manager: systemd starts processes in it and waits for them
            self.assertEqual(scopes, ["user.slice/user-1001.slice/session-3.scope",
                                      "user.slice/user-1001.slice/session-9.scope"])
            rv = {"tool": "user_freeze", "uid": 1001, "scopes": scopes}
            self.assertTrue(a.apply(rv))
            self.assertEqual(a.applied({}, rv)[0], True)
            self.assertEqual(Path(sl, "cgroup.freeze").read_text(), "0")        # the slice: a new login is not frozen
            self.assertIn("1001", a.revert(rv))
            self.assertEqual(Path(sl, "session-3.scope", "cgroup.freeze").read_text(), "0")
            for bad in ({**rv, "uid": 0}, {**rv, "scopes": ["system.slice"]},
                        {**rv, "scopes": ["user.slice/user-1001.slice"]},
                        {**rv, "scopes": ["user.slice/user-1002.slice/session-1.scope"]},
                        {**rv, "scopes": ["user.slice/user-1001.slice/user@1001.service"]},
                        {**rv, "scopes": ["user.slice/user-1001.slice/../../system.slice"]}, {**rv, "scopes": []}):
                self.assertFalse(a.apply(bad), bad)     # never the system's processes, nor another account's
            self.assertEqual(Path(fs, "system.slice", "cgroup.freeze").read_text(), "0")
            self.assertEqual(Path(fs, "user.slice", "user-0.slice", "cgroup.freeze").read_text(), "0")
            self.assertEqual(Path(sl, "cgroup.freeze").read_text(), "0")

    def test_what_is_stopped_goes_to_a_frozen_cell(self):
        rv = {"tool": "sigstop", "pids": [42, 43], "exe": "/usr/bin/x", "births": {"42": 1, "43": 2}}
        with mock.patch.object(contain, "_stop", side_effect=lambda p, b: p == 42), \
                mock.patch.object(freezer, "_freeze_held") as cell:
            self.assertTrue(contain._hold(rv))
            self.assertEqual(rv["pids"], [42])
            cell.assert_called_once_with(rv)
        with mock.patch.object(contain, "_stop", return_value=False), mock.patch.object(freezer, "_freeze_held") as cell:
            self.assertFalse(contain._hold(rv))
            cell.assert_not_called()

    def test_what_arx_held_for_a_while_lasts_as_long_as_the_containment(self):
        for who, fp in (("user:alice", "a1"), ("user:bob", "b1")):
            blocking.register_block({"fp_key": fp, "kind": "actor", "detail": fp},
                                    {"tool": "acct_freeze", "user": who[5:], "uid": 1001, "scopes": []}, ttl_min=30)
            blocks = blocking._load_blocks()
            blocks[-1]["actor"] = who
            blocking._save_blocks(blocks)
        kept = contain._keep_holds("alice")
        until = {b["actor"]: b["expires_at"] for b in blocking._load_blocks()}
        self.assertEqual(kept, [b["fp"] for b in blocking._load_blocks() if b["actor"] == "user:alice"])
        self.assertIsNone(until["user:alice"])
        self.assertIsNotNone(until["user:bob"])

    def test_gpasswd_only_for_that_same_account(self):
        a = actuators.REGISTRY["gpasswd"]
        runs = []
        with mock.patch("arx.runcmd.tool", return_value="/usr/bin/gpasswd"), \
                mock.patch("arx.runcmd.run", side_effect=lambda argv, **k: runs.append(argv) or
                           mock.Mock(returncode=0)), \
                mock.patch.object(actuators, "note_own_write"):
            self.assertTrue(a.apply({"tool": "gpasswd", "user": "alice", "uid": 1001, "group": "docker"}))
            self.assertIn("docker", a.revert({"tool": "gpasswd", "user": "alice", "uid": 1001, "group": "docker"}))
            self.assertFalse(a.apply({"tool": "gpasswd", "user": "alice", "uid": 999, "group": "docker"}))
            self.assertFalse(a.apply({"tool": "gpasswd", "user": "alice; rm", "uid": 1001, "group": "docker"}))
        self.assertEqual(runs, [["gpasswd", "-d", "alice", "docker"], ["gpasswd", "-a", "alice", "docker"]])

    def test_linger_and_the_last_admin_lock(self):
        runs = []
        with mock.patch("arx.runcmd.tool", return_value="/usr/bin/loginctl"), \
                mock.patch("arx.runcmd.run", side_effect=lambda argv, **k: runs.append(argv) or
                           mock.Mock(returncode=0)):
            a = actuators.REGISTRY["linger"]
            self.assertTrue(a.apply({"tool": "linger", "user": "alice"}))
            self.assertIn("alice", a.revert({"tool": "linger", "user": "alice"}))
        self.assertEqual(runs, [["loginctl", "disable-linger", "alice"], ["loginctl", "enable-linger", "alice"]])

    def test_the_account_lock_refuses_the_last_admin_unless_a_person_named_it(self):
        self.last_admin = True
        with mock.patch.object(accounts_lock, "_shadow_state", return_value=(False, "")), \
                mock.patch("arx.runcmd.tool", return_value="/usr/sbin/usermod"), \
                mock.patch("arx.modules.response.policy._out_of_bounds", return_value=set()):
            ok, msg = accounts_lock._lock_account("alice", {"kind": "account_contained"})
            self.assertFalse(ok)
            self.assertIn("última", msg)
            with mock.patch("arx.modules.response.policy._intend_block", return_value=None):
                ok, msg = accounts_lock._lock_account("alice", {"kind": "account_contained"}, allow_last_admin=True)
            self.assertNotIn("última", msg)        # past the check (here it stops at the record on disk)


class Sudoers(unittest.TestCase):
    def test_own_and_shared(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(f"{d}/etc/sudoers.d")
        Path(d, "etc/sudoers").write_text("root ALL=(ALL) ALL\n%sudo ALL=(ALL) ALL\n")
        Path(d, "etc/sudoers.d/90-alice").write_text("# lab\nalice ALL=(ALL) NOPASSWD: ALL\n")
        Path(d, "etc/sudoers.d/91-team").write_text("alice, bob ALL=(root) /usr/bin/apt\n")
        Path(d, "etc/sudoers.d/92-bob").write_text("bob ALL=(ALL) ALL\n")
        own, shared = contain._sudoers_of("alice", root=d)
        self.assertEqual(own, [f"{d}/etc/sudoers.d/90-alice"])
        self.assertEqual(shared, [f"{d}/etc/sudoers.d/91-team"])


# ── the command and the channel ──────────────────────────────────────────────
class Command(Isolated):
    def run_cli(self, *a, **k):
        out = io.StringIO()
        with mock.patch.object(contain, "_is_root", return_value=True), redirect_stdout(out), \
                mock.patch.object(contain, "requester", return_value={"user": "admin", "loginuid": 1000, "ip": None}):
            rc = contain.cli(*a, **k)
        return rc, out.getvalue()

    def test_the_list_by_default_and_nothing_changes(self):
        with mock.patch.object(contain, "apply") as ap:
            rc, out = self.run_cli("alice")
        self.assertEqual(rc, 0)
        self.assertIn("no se ha cambiado nada", out)
        ap.assert_not_called()

    def test_apply_asks_and_needs_an_arx_account(self):
        with mock.patch.object(contain, "apply") as ap:
            rc, out = self.run_cli("alice", do_apply=True, ask=lambda q: "n", authorize=lambda p, a: "m")
            self.assertEqual(rc, 1)
            ap.assert_not_called()
            rc, out = self.run_cli("alice", do_apply=True, yes=True, authorize=lambda p, a: None)
            self.assertEqual(rc, 1)
            ap.assert_not_called()
            ap.return_value = {"done": [{"id": "lock", "ok": True, "done": "x"}], "stamp": "s"}
            asked = []
            rc, out = self.run_cli("alice", do_apply=True, ask=lambda q: "s",
                                   authorize=lambda p, a: asked.append((p, a)) or "mauricio")
        self.assertEqual(rc, 0)
        self.assertEqual(asked[0][0], "decide")
        self.assertIn("users contain alice", asked[0][1])
        self.assertEqual(ap.call_args.args[2], "mauricio")

    def test_observe_only_applies_nothing(self):
        with mock.patch.object(contain, "apply") as ap:
            rc, out = self.run_cli("alice", do_apply=True, yes=True, authorize=lambda p, a: "m",
                                   cfg={"observe_only": True})
        self.assertEqual(rc, 1)
        self.assertIn("modo de prueba", out)
        ap.assert_not_called()

    def test_root_only_and_json(self):
        with mock.patch.object(contain, "_is_root", return_value=False), redirect_stdout(io.StringIO()):
            self.assertEqual(contain.cli("alice"), 2)
        out = io.StringIO()
        with mock.patch.object(contain, "_is_root", return_value=True), mock.patch("sys.stdout", out), \
                mock.patch.object(contain, "requester", return_value={"user": None, "loginuid": None, "ip": None}):
            contain.cli("alice", as_json=True)
        self.assertEqual(json.loads(out.getvalue())["user"], "alice")

    def test_the_parser(self):
        from arx import cli
        a = cli.build_parser().parse_args(["users", "contain", "alice", "--apply", "--items", "lock,keys",
                                           "--accept-lockout"])
        self.assertEqual((a.uaction, a.account, a.apply, a.items, a.accept_lockout), ("contain", "alice", True,
                                                                                      "lock,keys", True))


class Telegram(Isolated):
    def setUp(self):
        super().setUp()
        contain.config.write_json(contain._bindings_path(), {"ana": {"1000": {"user": "admin"}}})   # ana is admin
        from arx.modules import telegram
        p = mock.patch.object(telegram, "_by", return_value="telegram:ana")
        p.start()
        self.addCleanup(p.stop)

    def test_the_plan_then_with_the_code(self):
        from arx.modules import response, telegram
        with mock.patch.object(response, "record"):
            with mock.patch.object(contain, "apply") as ap:
                text = telegram.handle_text("/contener alice", {})
                self.assertIn("/contener alice <código>", text)
                ap.assert_not_called()
                with mock.patch.object(telegram, "_check_code", return_value="No se ha hecho nada: código."):
                    self.assertIn("No se ha hecho", telegram.handle_text("/contain alice 123456", {}))
                ap.assert_not_called()
                ap.return_value = {"done": [{"id": "lock", "ok": True, "done": "x"}]}
                with mock.patch.object(telegram, "_check_code", return_value=None) as cc, \
                        mock.patch.object(telegram, "_may", return_value=None):
                    text = telegram.handle_text("/contain alice 123456", {})
                cc.assert_called_once()
                self.assertEqual(cc.call_args.args[2], "decide")
                self.assertIn("contenida", text)
                ap.assert_called_once()


    def test_from_the_chat_only_the_default_items_and_never_in_test_mode(self):
        from arx.modules import response, telegram
        self.last_admin = True                          # what could lock someone out stays out of the chat
        with mock.patch.object(response, "record"), mock.patch.object(telegram, "_check_code", return_value=None), \
                mock.patch.object(telegram, "_may", return_value=None), \
                mock.patch.object(contain, "apply", return_value={"done": []}) as ap:
            telegram.handle_text("/contain alice 123456", {})
            ids = [i["id"] for i in ap.call_args.args[1]]
            self.assertNotIn("lock", ids)
            self.assertNotIn("kill", ids)
            self.assertNotIn("freeze", ids)                 # I1: frozen, a new login of it would hang
            ap.reset_mock()
            text = contain.telegram("alice", "123456", "ana", {"observe_only": True})
            ap.assert_not_called()
            self.assertIn("observe_only", text)


class TheWindowOfThatAccountOnly(unittest.TestCase):
    """Containing an account closes the change window one of its sessions opened, never another account's."""

    def keeper(self, windows, until):
        import types

        from arx.modules import selfprotect
        k = types.SimpleNamespace(unlocked_until=until, last_window=0.0, sg=None, word=None, events=[],
                                  lock=mock.MagicMock(), windows=windows, on_window=None, _core_window=lambda: None)
        k._unlock_until = lambda u, pid, what, account=None: selfprotect.Keeper._unlock_until(k, u, pid, what, account)
        return k, selfprotect

    def test_only_its_own(self):
        now = time.time()
        ana = {"account": "ana", "loginuid": 1001, "ses": 7, "since": now - 10, "until": now + 300}
        k, sp = self.keeper([ana], now + 300)
        from arx.modules import opwrites
        with mock.patch.object(sp.config, "load_config", lambda: {}), mock.patch.object(opwrites, "boot_now",
                                                                                         lambda: 50.0):
            self.assertEqual(sp.Keeper._lock_window_of(k, 1002, None, 4242), {"ok": True, "closed": False})
            self.assertEqual(sp.Keeper._lock_window_of(k, 1001, 8, 4242)["closed"], False)   # another session
            self.assertGreater(k.unlocked_until, now)
            self.assertTrue(sp.Keeper._lock_window_of(k, 1001, 7, 4242)["closed"])
        self.assertEqual(k.unlocked_until, 0.0)
        self.assertFalse(sp.Keeper._lock_window_of(k, "1001", 7, 4242)["ok"])
        k2, _ = self.keeper([{**ana, "until": now - 1}], now + 300)      # its window ended, another one is open
        self.assertFalse(sp.Keeper._lock_window_of(k2, 1001, None, 4242)["closed"])

    def test_contain_asks_for_that_session_s_window(self):
        from arx.modules import selfprotect
        asked = []
        with mock.patch.object(selfprotect, "ask_gate", side_effect=lambda r: asked.append(r) or {"ok": True,
                                                                                                  "closed": True}), \
                mock.patch("arx.modules.response._base.record"):
            r = contain._apply_one("alice", 1001, {"id": "window", "kind": "window", "text": "x", "ses": 7}, "s",
                                   "ana", {})
        self.assertEqual(asked, [{"op": "lock", "loginuid": 1001, "ses": 7}])
        self.assertTrue(r["ok"])


class KeyFiles(unittest.TestCase):
    """What is read in the account's own folder: only a regular file, held before it is opened. A link is followed
    step by step: to a file of the account in its home, that file is the one taken; elsewhere, it is said."""
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x\n"

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.home = os.path.join(self.d, "home", "alice")
        os.makedirs(os.path.join(self.home, ".ssh"))
        self.acc = {"name": "alice", "uid": os.getuid(), "home": self.home}

    def files(self, paths, notes=None):
        from arx.modules import users
        with mock.patch.object(users, "sshd_settings", return_value=None), \
                mock.patch.object(users, "key_files", return_value=paths):
            return contain._key_files(self.acc, notes)

    def test_a_regular_file(self):
        k = os.path.join(self.home, ".ssh", "authorized_keys")
        Path(k).write_text(self.KEY)
        got = self.files([k])
        self.assertEqual([(g["path"], len(g["fingerprints"])) for g in got], [(k, 1)])

    def test_a_link_to_its_own_file_takes_that_file(self):
        real = os.path.join(self.home, "keys.txt")
        Path(real).write_text(self.KEY)
        k = os.path.join(self.home, ".ssh", "authorized_keys")
        os.symlink("../keys.txt", k)
        got = self.files([k])
        self.assertEqual([(g["path"], g["link"], g["target"]) for g in got], [(real, k, "../keys.txt")])

    def test_a_link_to_a_file_of_someone_else_in_its_home_is_said(self):
        real = os.path.join(self.home, "keys.txt")
        Path(real).write_text(self.KEY)
        k = os.path.join(self.home, ".ssh", "authorized_keys")
        os.symlink("../keys.txt", k)
        self.acc["uid"] = os.getuid() + 1          # the file is not the account's
        notes = []
        self.assertEqual(self.files([k], notes), [])
        self.assertEqual(len(notes), 1)

    def test_a_link_out_of_its_home_or_a_fifo_is_said_and_not_read(self):
        outside = os.path.join(self.d, "elsewhere")
        Path(outside).write_text(self.KEY)
        k = os.path.join(self.home, ".ssh", "authorized_keys")
        os.symlink(outside, k)
        fifo = os.path.join(self.home, ".ssh", "authorized_keys2")
        os.mkfifo(fifo)
        notes = []
        t = time.monotonic()
        self.assertEqual(self.files([k, fifo], notes), [])
        self.assertLess(time.monotonic() - t, 2.0)
        self.assertEqual(len(notes), 1)
        self.assertIn(outside, notes[0])


class Containers(unittest.TestCase):
    """The account's containers, whatever runs them, by what does not depend on closeness."""
    ID = {k: (c * 64) for k, c in (("docker", "a"), ("rootless", "b"), ("rootful", "c"), ("nerd", "d"),
                                    ("other", "e"))}

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.proc = os.path.join(self.d, "proc")
        cgs = {"10": (f"0::/system.slice/docker-{self.ID['docker']}.scope", "4294967295"),
               "11": (f"0::/user.slice/user-1001.slice/user@1001.service/user.slice/libpod-{self.ID['rootless']}.scope",
                      "1001"),
               "12": (f"0::/machine.slice/libpod-{self.ID['rootful']}.scope", "1001"),
               "13": (f"0::/system.slice/nerdctl-{self.ID['nerd']}.scope", "4294967295"),
               "14": (f"0::/system.slice/docker-{self.ID['other']}.scope", "4294967295"),
               "15": (f"0::/machine.slice/libpod-conmon-{self.ID['rootful']}.scope", "1001"),
               "16": ("0::/user.slice/user-1001.slice/session-3.scope", "1001"),
               "17": ("0::/lxc.payload.web1/init.scope", "1001")}        # a whole system inside: not paused
        for pid, (cg, luid) in cgs.items():
            os.makedirs(os.path.join(self.proc, pid))
            Path(self.proc, pid, "cgroup").write_text(cg + "\n")
            Path(self.proc, pid, "loginuid").write_text(luid)
        self.nerd = os.path.join(self.d, "nerdctl")
        os.makedirs(os.path.join(self.nerd, "1935db59", "names", "default"))
        Path(self.nerd, "1935db59", "names", "default", "web").write_text(self.ID["nerd"])
        from arx.modules import actionlog
        logged = [{"what": "container_start", "certainty": "strong", "object": {"id": self.ID["docker"],
                                                                                "container": "db"}},
                  {"what": "container_cmd", "certainty": "strong", "object": {"tool": "nerdctl", "name": "web"}},
                  {"what": "container_start", "certainty": "weak", "object": {"id": self.ID["other"]}}]
        for p in (mock.patch.object(actionlog, "read", return_value=logged),
                  mock.patch.object(contain, "NERDCTL_ROOT", self.nerd),
                  mock.patch("arx.modules.containers.own_root", return_value="")):
            p.start()
            self.addCleanup(p.stop)

    def test_each_runtime_by_its_own_proof(self):
        got = {c["runtime"]: (c["id"], c["why"]) for c in contain._containers_of("alice", 1001, proc=self.proc)}
        self.assertEqual(got, {"docker": (self.ID["docker"], "action_log"),
                               "podman": (self.ID["rootless"], "user_slice"),
                               "nerdctl": (self.ID["nerd"], "action_log")} | {})
        self.assertNotIn(self.ID["other"], [c["id"] for c in contain._containers_of("alice", 1001, proc=self.proc)])

    def test_podman_with_root_by_the_login_identity_of_its_processes(self):
        ids = [c["id"] for c in contain._containers_of("alice", 1001, proc=self.proc) if c["why"] == "loginuid"]
        self.assertEqual(ids, [self.ID["rootful"]])      # the container, not its conmon

    def test_another_account_has_none_of_them(self):
        from arx.modules import actionlog
        with mock.patch.object(actionlog, "read", return_value=[]):
            self.assertEqual(contain._containers_of("bob", 1002, proc=self.proc), [])


# ── second round (rev-013-f3) ────────────────────────────────────────────────
class WhatItLaunchedAsRoot(unittest.TestCase):
    """C1: what the account set running as root outside its slice, from the action log, with its certainty."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.cg = os.path.join(self.d, "cg")
        for unit in ("job1.service", "web.service", "run-u55.service", "job2.service", "pkg.service"):
            os.makedirs(os.path.join(self.cg, "system.slice", unit))
            Path(self.cg, "system.slice", unit, "cgroup.procs").write_text("123\n")
        p = mock.patch.object(freezer, "CGROUP_FS", self.cg)
        p.start()
        self.addCleanup(p.stop)

    def acts(self, *rows):
        return [{"what": w, "certainty": c, "object": o, "when": {"t": t}} for w, c, o, t in rows]

    def test_units_timers_and_tasks(self):
        from arx.modules import actionlog
        born = os.stat(os.path.join(self.cg, "system.slice", "run-u55.service")).st_ctime
        rows = self.acts(("service_run", "strong", {"unit": "job1"}, T0),
                         ("service_enable", "strong", {"unit": "web.service"}, T0),
                         ("service_enable", "strong", {"unit": "backup.timer"}, T0),
                         ("service_create", "strong", {"unit": "gone.service"}, T0),     # not running: nothing
                         ("service_run", "strong", {"unit": None}, born),
                         ("task_create", "strong", {"path": "/etc/cron.d/x"}, T0),
                         ("task_change", "strong", {"path": "/var/spool/cron/crontabs/root"}, T0),
                         ("service_create", "weak", {"unit": "job2"}, T0),          # made, but weak
                         ("service_create", "strong", {"unit": "pkg.service"}, T0))  # made and strong, of a package
        notes = []
        with mock.patch.object(actionlog, "read", return_value=rows), \
                mock.patch.object(contain, "_packaged_unit", side_effect=lambda u: u in ("web.service", "pkg.service")):
            items = {i["id"]: i for i in contain._launched("alice", notes)}
        self.assertEqual(set(items), {"unit:job1.service", "unit:web.service", "timer:backup.timer",
                                      "unit:run-u55.service", "task:/etc/cron.d/x", "unit:job2.service",
                                      "unit:pkg.service"})
        self.assertFalse(items["unit:job2.service"]["default"])            # weak
        self.assertFalse(items["unit:pkg.service"]["default"])             # a package's unit
        self.assertTrue(items["unit:job1.service"]["default"])
        self.assertFalse(items["unit:web.service"]["default"])            # a package's unit, even if strong
        self.assertFalse(items["unit:run-u55.service"]["default"])        # systemd-run without --unit: by when
        self.assertFalse(items["timer:backup.timer"]["default"])           # it only enabled it (I4)
        self.assertTrue(items["task:/etc/cron.d/x"]["default"])
        self.assertEqual(len(notes), 1)
        self.assertIn("crontabs/root", notes[0])

    def test_what_it_only_enabled_is_named_with_who_created_it(self):
        from arx.modules import actionlog
        rows = self.acts(("service_enable", "strong", {"unit": "job1"}, T0))
        made = [{"what": "service_create", "who": {"user": "ana"}, "object": {"unit": "job1.service"},
                 "when": {"at": "2026-06-01T10:00:00Z"}}]
        with mock.patch.object(actionlog, "read", side_effect=lambda acct=None, since=None, what=():
                               rows if acct else made), \
                mock.patch.object(contain, "_packaged_unit", return_value=False):
            items = {i["id"]: i for i in contain._launched("mallory", [])}
        it = items["unit:job1.service"]
        self.assertFalse(it["default"])
        self.assertIn("ana", it["text"])
        self.assertIn("2026-06-01", it["text"])

    def test_the_unit_tools_never_touch_arx_systemd_or_sshd(self):
        from arx.modules.response import freezer
        a = actuators.REGISTRY["unit_freeze"]
        Path(self.cg, "system.slice", "job1.service", "cgroup.freeze").write_text("0")
        for bad in ("arx.service", "systemd-journald.service", "ssh.service"):
            os.makedirs(os.path.join(self.cg, "system.slice", bad), exist_ok=True)
            Path(self.cg, "system.slice", bad, "cgroup.freeze").write_text("0")    # they exist: never touched
        with mock.patch.object(freezer, "CGROUP_FS", self.cg):
            self.assertTrue(a.apply({"unit": "job1.service"}))
            self.assertEqual(Path(self.cg, "system.slice", "job1.service", "cgroup.freeze").read_text(), "1")
            for bad in ("arx.service", "systemd-journald.service", "ssh.service", "../user.slice"):
                self.assertFalse(a.apply({"unit": bad}), bad)
            for bad in ("arx.service", "systemd-journald.service", "ssh.service"):
                self.assertEqual(Path(self.cg, "system.slice", bad, "cgroup.freeze").read_text(), "0")
            self.assertIn("job1", a.revert({"unit": "job1.service"}))
        t = actuators.REGISTRY["unit_stop"]
        with mock.patch("arx.runcmd.tool", return_value="/usr/bin/systemctl"), \
                mock.patch("arx.runcmd.run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(t.apply({"unit": "backup.timer"}))
            self.assertFalse(t.apply({"unit": "web.service"}))          # only timers
        self.assertEqual(run.call_args.args[0], ["systemctl", "stop", "backup.timer"])


class TheLastAdministratorKeepsItsDoor(Isolated):
    """I1: walk EVERY item that goes by default when the account is the last administrator (or whoever asks), from
    every channel, and prove that afterwards a way in that administers is still there. A kind added later that is not
    declared harmless for access cannot go by default, so this also covers what comes later."""

    def setUp(self):
        super().setUp()
        self.last_admin = True
        self.launched = [contain._item("unit", "unit:x.service", "x", unit="x.service"),
                         contain._item("timer", "timer:y.timer", "y", unit="y.timer"),
                         contain._item("task", "task:/etc/cron.d/z", "z", path="/etc/cron.d/z"),
                         contain._item("brandnew", "brandnew:1", "a kind that does not exist yet")]

    def doors_after(self, items):
        """What the door of the account needs, after applying `items` with every tool recorded."""
        touched = set()
        for p in (mock.patch.object(accounts_lock, "_lock_account", side_effect=lambda *a, **k:
                                    touched.add("lock") or (True, "")),
                  mock.patch.object(quarantine, "quarantine_file", side_effect=lambda p, **k:
                                    touched.add("keys" if "authorized_keys" in p else
                                                "sudoers" if "sudoers" in p else "file") or None),
                  mock.patch.object(accounts_lock, "_block_origin", side_effect=lambda *a, **k:
                                    touched.add("origin") or ""),
                  mock.patch.object(accounts_lock, "_close_sessions", side_effect=lambda uid:
                                    touched.add("kill") or ([], [])),
                  mock.patch.object(contain, "_refresh_gate"),
                  mock.patch.object(contain, "_run", return_value=(True, ""))):
            p.start()
            self.addCleanup(p.stop)
        for tool in ("user_freeze", "gpasswd", "linger", "unit_freeze", "unit_stop"):
            p = mock.patch.object(actuators.REGISTRY[tool], "apply", side_effect=lambda rv, t=tool:
                                  touched.add(t) or True)
            p.start()
            self.addCleanup(p.stop)
        contain.apply(self.pl, items, "m", {}, now=T0)
        return touched

    def test_every_default_item_from_the_server_and_from_the_chat(self):
        for me in ({"user": "admin", "loginuid": 1000, "ip": None}, {"user": None, "loginuid": None, "ip": None}):
            self.pl = contain.plan("alice", {}, me=me, now=T0)
            todo, _ = contain.chosen(self.pl, None)
            self.assertTrue({i["kind"] for i in todo} <= contain.ACCESS_SAFE, [i["id"] for i in todo])
            # J3: its units, containers and linger may be its only way in (a tunnel, a VPN): not by default either
            self.assertFalse({i["kind"] for i in todo} & contain.LAST_ADMIN_UNSAFE, [i["id"] for i in todo])
            self.assertNotIn("brandnew", [i["kind"] for i in todo])
            touched = self.doors_after(todo)
            # what the way in of the last administrator rests on is untouched: password, keys, groups, sudo rules,
            # its sessions, where it logs in from, its processes
            self.assertFalse(touched & {"lock", "keys", "gpasswd", "sudoers", "user_freeze", "origin", "kill"},
                             touched)


class SudoAsSudoSaysIt(unittest.TestCase):
    """C2: every way sudo names the account, and what sudo itself says before and after."""

    def test_aliases_uids_gids_and_includes(self):
        from arx.modules import users
        lines = [("/etc/sudoers", "User_Alias OPS = mallory, bob"), ("/etc/sudoers", "OPS ALL=(ALL) NOPASSWD: ALL"),
                 ("/etc/sudoers.d/10-x", "#1002 ALL=(ALL) ALL"), ("/etc/sudo.inc", "mallory ALL=(root) /bin/ls"),
                 ("/etc/sudoers", "%#1002 ALL=(ALL) /bin/id"), ("/etc/sudoers", "%sudo ALL=(ALL) ALL"),
                 ("/etc/sudoers.d/90-mallory", "mallory ALL=(ALL) ALL"), ("/etc/sudoers", "bob ALL=(ALL) ALL")]
        acc = {"name": "mallory", "uid": 1002, "gid": 1002}
        with mock.patch.object(users, "sudoers_lines", return_value=lines), \
                mock.patch.object(users, "read_groups", return_value={"sudo": (27, ["mallory"]),
                                                                      "mallory": (1002, [])}):
            got = contain._sudo_rules_naming(acc, ["/etc/sudoers.d/90-mallory"])
        paths = [p for p, _r in got]
        self.assertIn("/etc/sudoers", paths)          # by its alias, and by %#gid
        self.assertIn("/etc/sudoers.d/10-x", paths)   # by #uid
        self.assertIn("/etc/sudo.inc", paths)         # through an include
        self.assertNotIn("/etc/sudoers.d/90-mallory", paths)   # the one Arx moves
        self.assertFalse(any("bob ALL" in r for _p, r in got))
        self.assertFalse(any(r.startswith("%sudo") for _p, r in got))   # a group: the group item says it

    def test_the_primary_group_with_power_is_said(self):
        from arx.modules import users
        with mock.patch.object(users, "read_groups", return_value={"docker": (999, [])}):
            self.assertEqual(contain._primary_power("mallory", 999), "docker")
            self.assertIsNone(contain._primary_power("mallory", 1002))


class LastWayInIsDoors(unittest.TestCase):
    """J1/J2 (rev-013 cierre): the last administrator is decided by doors, the same guard as the automatic lock, from
    the start of the account's incident and without the cache."""

    def test_the_last_admin_asks_doors_from_the_start_of_the_incident(self):
        from arx.modules import doors
        seen = {}

        def fake(exclude=(), **kw):
            seen.update(kw, exclude=set(exclude))
            return [{"user": "bob", "state": "no", "ways": [], "admin": {"via": "sudo", "state": "no",
                                                                         "why": "shell"}}]
        with mock.patch.object(accounts_lock, "_admin_accounts", lambda: {"alice", "bob"}), \
                mock.patch.object(doors, "admins_with_door", fake), mock.patch.object(doors, "context", lambda s: {}), \
                mock.patch.object(contain, "_incident_start", lambda n: 1234.0):
            self.assertTrue(contain._last_admin("alice"))
        self.assertEqual((seen["since"], seen["fresh"], seen["exclude"]), (1234.0, True, {"alice"}))

    def test_with_the_real_doors(self):
        import test_0112_doors as td
        from arx.modules import doors
        for shell, expected in (("/bin/bash", ["bob"]), ("/usr/sbin/nologin", [])):
            box = td.Box(user="bob")
            self.addCleanup(box.close)
            td.apply(box, {"shell": shell})
            base = td._sealed_base(box, td.NOW - 30 * 86400, marks={"bob": "gate:m"})
            env = box.env()
            ctx = {"base": base, "origin_of": lambda u: ["127.0.0.1"], "marks": {"bob": "gate:m"},
                   "incidents": lambda at, until: False}
            with mock.patch.object(doors, "ENV", env), mock.patch.object(doors, "context", lambda s: ctx), \
                    mock.patch.object(doors, "_blocked_origins", lambda: set()), \
                    mock.patch.object(accounts_lock, "_admin_accounts", lambda: {"alice", "bob"}):
                self.assertEqual(contain.admin_doors(exclude={"alice"}, since=td.NOW - 3600), expected, shell)
                accounts_lock._LOCKOUT_HINT.pop("alice", None)
                self.assertEqual(contain._last_admin("alice", since=td.NOW - 3600), not expected)

    def test_the_incident_starts_with_the_oldest_open_finding_of_the_account(self):
        from arx.modules.response import findings_store
        st = {"a": {"target": {"user": "alice@203.0.113.9"}, "first_seen": 2000.0},
              "b": {"target": {"user": "alice"}, "first_seen": 1500.0},
              "c": {"target": {"user": "bob"}, "first_seen": 100.0}}
        with mock.patch.object(findings_store, "load_findings", return_value=st):
            self.assertEqual(contain._incident_start("alice"), 1500.0)


class SecondRound(Isolated):
    def test_whoever_asks_is_known_by_its_login_identity_alone(self):
        pl = self.plan(me={"user": None, "loginuid": 1001, "ip": None})
        by = {i["id"]: i for i in pl["items"]}
        self.assertEqual(by["lock"]["danger"], "self")

    def test_the_address_of_whoever_asks_comes_from_its_session_and_is_never_blocked(self):
        with mock.patch("builtins.open", mock.mock_open(read_data="7")), \
                mock.patch("arx.runcmd.tool", return_value="/usr/bin/loginctl"), \
                mock.patch.object(contain, "_run_out", return_value=(True, "198.51.100.1\n")) as ask, \
                mock.patch.dict(os.environ, {"SSH_CONNECTION": ""}):
            self.assertEqual(contain._session_ip(), "198.51.100.1")
        self.assertEqual(ask.call_args.args[0], ["loginctl", "show-session", "7", "-p", "RemoteHost", "--value"])
        self.origins = ["198.51.100.1", "203.0.113.9"]
        pl = self.plan(me={"user": "admin", "loginuid": 1000, "ip": "198.51.100.1"})
        self.assertNotIn("origin:198.51.100.1", self.ids(pl))

    def test_an_address_other_accounts_used_is_not_by_default(self):
        self.shared = {"203.0.113.9": ["admin"]}
        pl = self.plan()
        it = {i["id"]: i for i in pl["items"]}["origin:203.0.113.9"]
        self.assertFalse(it["default"])
        self.assertIn("admin", it["text"])

    def test_the_last_admin_is_checked_again_when_it_is_locked(self):
        pl = self.plan()
        self.last_admin = True        # between the plan and the apply, the other administrator was contained
        with mock.patch.object(accounts_lock, "_lock_account") as lk:
            rep = contain.apply(pl, [i for i in pl["items"] if i["kind"] == "lock"], "m", {}, now=T0)
        lk.assert_not_called()
        self.assertFalse(rep["done"][0]["ok"])

    def test_keys_groups_and_sudoers_are_checked_again_too(self):
        """J4: two containments at once (alice and bob) would take each other's way in: each step that touches it is
        checked again just before."""
        pl = self.plan()
        self.last_admin = True
        steps = [i for i in pl["items"] if i["kind"] in ("keys", "group", "sudoers")]
        self.assertTrue(steps)
        with mock.patch.object(quarantine, "quarantine_file") as q, \
                mock.patch.object(actuators.REGISTRY["gpasswd"], "apply") as g:
            rep = contain.apply(pl, steps, "m", {}, now=T0)
        q.assert_not_called()
        g.assert_not_called()
        self.assertFalse(any(d["ok"] for d in rep["done"]))

    def test_what_was_not_by_default_is_also_marked_for_the_last_admin(self):
        """J4: a shared origin was already not by default; for the last administrator it also says why, and needs
        --accept-lockout when named."""
        self.last_admin = True
        pl = self.plan()
        others = [i for i in pl["items"] if i["kind"] not in contain.ACCESS_SAFE]
        self.assertTrue(others)
        self.assertTrue(all(i["danger"] for i in others), [(i["id"], i["danger"]) for i in others])
        _todo, problems = contain.chosen(pl, [others[0]["id"]])
        self.assertTrue(problems)

    def test_without_a_binding_the_chat_asks_and_changes_nothing(self):
        from arx.modules import response
        with mock.patch.object(response, "record"), mock.patch.object(contain, "apply") as ap:
            text = contain.telegram("alice", "123456", "nadie", {})
            ap.assert_not_called()
            self.assertIn("ajena", text)
            contain.telegram("alice", "123456", "nadie", {}, not_mine=True)
            ap.assert_called_once()

    def test_the_binding_is_by_the_session_never_by_the_name(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "self"))
        Path(d, "self", "loginuid").write_text("1001")
        with mock.patch("pwd.getpwuid", return_value=fake_pw("alice")), \
                mock.patch.object(contain, "_session_ip", return_value=None):
            contain.bind("mauricio", proc=d)
        me = contain.chat_requester("mauricio")
        self.assertEqual((me["loginuids"], me["bound"]), ([1001], True))
        self.assertEqual(contain.chat_requester("alice")["loginuids"], [])     # same name as an account: nothing
        pl = contain.plan("alice", {}, me=me, now=T0)
        self.assertEqual({i["id"]: i for i in pl["items"]}["lock"]["danger"], "self")

    def test_in_the_chat_your_own_account_is_marked(self):
        from arx.modules import actionlog
        with mock.patch.object(actionlog, "_gate_windows", return_value=[{"account": "ana", "loginuid": 1001}]):
            me = contain.chat_requester("ana")
        self.assertEqual(me["loginuids"], [1001])
        pl = contain.plan("alice", {}, me=me, now=T0)
        by = {i["id"]: i for i in pl["items"]}
        self.assertEqual(by["lock"]["danger"], "self")
        text = "\n".join(contain._chat_lines(pl["items"]))
        self.assertNotIn("203.0.113.9", text)
        self.assertNotIn("/home/alice", text)
        self.assertNotIn("SHA256", text)

    def test_the_chat_never_shows_addresses_keys_or_paths(self):
        from arx.modules import response
        with mock.patch.object(response, "record"):
            text = contain.telegram("alice", None, "ana", {})
        for secret in ("203.0.113.9", "/home/alice", "SHA256:a", "90-alice"):
            self.assertNotIn(secret, text)
        self.assertIn("/contener alice", text)


class SecondRoundApplying(Applying):
    def test_the_intention_is_written_before_each_step(self):
        pl = self.plan()
        seen = []

        def die(name, uid, item, stamp, by, cfg):
            seen.append([x["ok"] for x in contain.load()["alice"]["items"]])
            raise SystemExit
        with mock.patch.object(contain, "_apply_one", side_effect=die):
            with self.assertRaises(SystemExit):
                contain.apply(pl, contain.chosen(pl, None)[0], "m", {}, now=T0)
        self.assertEqual(seen, [[None]])
        self.assertEqual(contain.load()["alice"]["items"][0]["done"], "…")

    def test_a_second_containment_adds_to_the_first(self):
        pl = self.plan()
        contain.apply(pl, [i for i in pl["items"] if i["kind"] == "lock"], "m", {}, now=T0)
        contain.apply(pl, [i for i in pl["items"] if i["kind"] == "linger"], "m", {}, now=T0 + 60)
        self.assertEqual([x["id"] for x in contain.load()["alice"]["items"]], ["lock", "linger"])

    def test_what_could_not_be_undone_stays_and_origins_are_lifted(self):
        pl = self.plan()
        contain.apply(pl, contain.chosen(pl, ["keys", "origin"])[0], "m", {}, now=T0)
        with mock.patch.object(quarantine, "restore_quarantined", return_value="no se pudo"), \
                mock.patch.object(blocking, "unblock", side_effect=lambda q, **k: (True, f"lifted {q}")) as ub:
            out = contain.undo_all("alice", "m")
        self.assertIn(mock.call("203.0.113.9", by="m"), ub.call_args_list)
        self.assertFalse(dict((i, ok) for i, ok, _m in out)["keys:/home/alice/.ssh/authorized_keys"])
        left = contain.load()["alice"]["items"]
        self.assertEqual([x["id"] for x in left], ["keys:/home/alice/.ssh/authorized_keys"])

    def test_sudoers_restored_only_if_sudo_still_parses(self):
        pl = self.plan()
        contain.apply(pl, [i for i in pl["items"] if i["kind"] == "sudoers"], "m", {}, now=T0)
        self.calls.clear()
        with mock.patch.object(quarantine, "restore_quarantined", return_value="restaurado"), \
                mock.patch.object(contain, "_run", return_value=(False, "parse error")):
            out = contain.undo_all("alice", "m")
        self.assertFalse(out[0][1])
        self.assertIn(("quarantine", "/etc/sudoers.d/90-alice"), self.calls)    # back to the vault
        self.assertIn("alice", contain.load())

    def test_sudo_is_asked_after_and_never_said_gone_while_it_is_there(self):
        self.sudo = [{"cmd": "ALL"}]
        pl = self.plan()
        rep = contain.apply(pl, [i for i in pl["items"] if i["kind"] in ("group", "sudoers")], "m", {}, now=T0)
        last = rep["done"][-1]
        self.assertEqual((last["id"], last["ok"]), ("sudo", False))
        self.assertIn("ALL", last["done"])

    def test_what_was_already_stopped_or_frozen_is_left_so(self):
        pl = self.plan()
        fz = [i for i in pl["items"] if i["kind"] == "freeze"][0]
        fz = {**fz, "outside": {"/usr/bin/x": [[4242, 1], [4243, 2]]}}
        with mock.patch.object(actuators.REGISTRY["user_freeze"], "applied", return_value=(True, {})), \
                mock.patch.object(contain, "_stopped_now", side_effect=lambda pid: pid == 4242), \
                mock.patch.object(contain, "_stop", side_effect=lambda pid, b: self.calls.append(("stop", pid)) or True):
            rep = contain.apply(pl, [fz], "m", {}, now=T0)
        self.assertNotIn(("freeze", 1001), self.calls)   # frozen before: not ours
        self.assertEqual([c for c in self.calls if c[0] == "stop"], [("stop", 4243)])
        self.assertNotIn("user_freeze", [b["revert"]["tool"] for b in blocking._load_blocks()])
        self.assertTrue(rep["done"][0]["ok"])


class AfterACut(SecondRoundApplying):
    """I3: a step whose result never got written: the real state decides, and the record stays until it is settled."""

    def test_the_intention_of_each_tool_is_on_the_disk_before_it_acts(self):
        from arx.modules.response import intents
        pl = self.plan()
        seen = []

        def apply_and_die(rv):
            seen.append(len(intents._load_intents()))
            raise SystemExit
        with mock.patch.object(actuators.REGISTRY["gpasswd"], "apply", side_effect=apply_and_die):
            with self.assertRaises(SystemExit):
                contain.apply(pl, [i for i in pl["items"] if i["id"] == "group:sudo"], "m", {}, now=T0)
        self.assertEqual(seen, [1])                     # its intention was already there

    def test_undo_settles_by_the_real_state(self):
        pl = self.plan()
        stamp = "20270115T080000Z"
        items = {i["id"]: i for i in pl["items"]}
        rec = {"uid": 1001, "stamp": stamp, "items": [
            {"id": "lock", "ok": None, "undo": None, "stamp": stamp,
             "expect": contain._expected("alice", items["lock"], stamp, "m")},
            {"id": "group:sudo", "ok": None, "undo": None, "stamp": stamp,
             "expect": contain._expected("alice", items["group:sudo"], stamp, "m")},
            {"id": "keys:/home/alice/.ssh/authorized_keys", "ok": None, "undo": None, "stamp": stamp,
             "expect": contain._expected("alice", items["keys:/home/alice/.ssh/authorized_keys"], stamp, "m")}]}
        contain._save({"alice": rec})
        # the group step was done before the cut: its block is in the registry
        f = contain._finding("alice", items["group:sudo"], stamp, "m")
        contain._register(f, {"tool": "gpasswd", "user": "alice", "uid": 1001, "group": "sudo"})
        with mock.patch.object(accounts_lock, "_shadow_state", return_value=(True, "1")), \
                mock.patch.object(accounts_lock, "unlock_account", side_effect=lambda u: self.calls.append(("unlock", u))
                                  or "usermod -U"), \
                mock.patch.object(blocking, "unblock", side_effect=lambda q, **k: self.calls.append(("unblock", q))
                                  or (True, "ok")), \
                mock.patch.object(quarantine, "list_quarantine", return_value=[]), \
                mock.patch("os.path.lexists", return_value=False):
            out = dict((i, ok) for i, ok, _m in contain.undo_all("alice", "m"))
        self.assertTrue(out["lock"])
        self.assertIn(("unlock", "alice"), self.calls)
        self.assertTrue(out["group:sudo"])
        from arx.modules.response import policy
        self.assertIn(("unblock", policy.fingerprint(f)), self.calls)
        self.assertFalse(out["keys:/home/alice/.ssh/authorized_keys"])        # cannot be told: it stays, said
        self.assertEqual([x["id"] for x in contain.load()["alice"]["items"]], ["keys:/home/alice/.ssh/authorized_keys"])


class OwnProcessesAndRequester(unittest.TestCase):
    """C6: whoever asks is never stopped, nor its parent; it is known by its login identity."""

    def test_outside_pids_never_stop_arx_or_its_parent(self):
        procs = [{"pid": os.getpid(), "birth": 1}, {"pid": os.getppid(), "birth": 2}, {"pid": 1, "birth": 3},
                 {"pid": 999999, "birth": 4}]
        real_open = open

        def fake_open(path, *a, **k):
            if str(path).startswith("/proc/") and str(path).endswith("/cgroup"):
                return io.StringIO("0::/system.slice/x.service\n")
            return real_open(path, *a, **k)
        with mock.patch.object(accounts_lock, "_account_processes", return_value=procs), \
                mock.patch("builtins.open", side_effect=fake_open), \
                mock.patch("os.readlink", return_value="/usr/bin/x"):
            got = contain._outside_pids(1001)
        self.assertEqual([p for p, _b in got.get("/usr/bin/x", [])], [999999])

    def test_what_runs_in_its_user_manager_is_held_one_by_one(self):
        cgs = {"41": "0::/user.slice/user-1001.slice/session-3.scope\n",
               "42": "0::/user.slice/user-1001.slice/user@1001.service/app.slice/x.service\n",
               "43": "0::/system.slice/run-1.service\n"}
        real_open = open
        with mock.patch.object(accounts_lock, "_account_processes",
                               return_value=[{"pid": int(p), "birth": 1} for p in cgs]), \
                mock.patch("builtins.open", side_effect=lambda p, *a, **k: io.StringIO(cgs[str(p).split("/")[2]])
                           if str(p).startswith("/proc/4") else real_open(p, *a, **k)), \
                mock.patch("os.readlink", return_value="/usr/bin/x"):
            self.assertEqual(contain._outside_pids(1001), {"/usr/bin/x": [(42, 1), (43, 1)]})

    def test_the_requester_by_its_login_identity(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "self"))
        Path(d, "self", "loginuid").write_text("1001")
        Path(d, "self", "sessionid").write_text("4294967295")
        with mock.patch("pwd.getpwuid", return_value=fake_pw("alice")), mock.patch.dict(os.environ, {}, clear=True):
            me = contain.requester(proc=d)
        self.assertEqual((me["user"], me["loginuid"], me["loginuids"]), ("alice", 1001, [1001]))


class OriginsShared(unittest.TestCase):
    def test_shared_and_own(self):
        from arx.modules import users
        logins = {"alice": [{"t": T0 - 60, "origin": "203.0.113.9"}, {"t": T0 - 60, "origin": "192.0.2.7"},
                            {"t": T0 - 90, "origin": "198.51.100.1"}],
                  "admin": [{"t": T0 - 3600, "origin": "192.0.2.7"}]}
        with mock.patch.object(users, "merge_logins", return_value=logins), \
                mock.patch.object(users, "journal_logins", return_value={}), \
                mock.patch.object(users, "wtmp_logins", return_value={}):
            got = contain._origins_of("alice", {"ip": "198.51.100.1"}, T0)
        self.assertEqual(got, [{"ip": "203.0.113.9", "shared": []}, {"ip": "192.0.2.7", "shared": ["admin"]}])


if __name__ == "__main__":
    unittest.main()


class ClosingReviewF3(Isolated):
    """The mutants that lived in the closing review of F3."""

    def test_the_reserved_names_are_never_bound(self):
        for name in ("root", "word"):
            with mock.patch.object(contain, "requester", return_value={"loginuid": 1000, "user": "ana"}):
                contain.bind(name)
            self.assertNotIn(name, contain.bindings())
        with mock.patch.object(contain, "requester", return_value={"loginuid": 1000, "user": "ana"}):
            contain.bind("ana")
        self.assertIn("ana", contain.bindings())

    def test_a_step_that_fails_lets_go_of_its_intention(self):
        from arx.modules.response import intents, policy
        dropped = []
        with mock.patch.object(policy, "_intend_block", return_value="i1"), \
                mock.patch.object(intents, "_drop_intent", side_effect=dropped.append):
            self.assertEqual(contain._intended({"fp_key": "x"}, {"tool": "t"}, lambda: False), (False, None))
        self.assertEqual(dropped, ["i1"])

    def test_freezing_an_account_with_no_session_now_is_said_and_done(self):
        pl = self.plan()
        it = [i for i in pl["items"] if i["kind"] == "freeze"]
        with mock.patch.object(actuators.REGISTRY["user_freeze"], "scopes_of", return_value=[]):
            rep = contain.apply(pl, it, "m", {}, now=T0)
        self.assertTrue(rep["done"][0]["ok"])
        self.assertIn("nada que congelar", rep["done"][0]["done"])

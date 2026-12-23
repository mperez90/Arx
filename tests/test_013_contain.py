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
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import contain  # noqa: E402
from arx.modules.response import accounts_lock, actuators, blocking, quarantine  # noqa: E402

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
        self.protected = {}
        patches = [
            mock.patch("pwd.getpwnam", side_effect=fake_pw),
            mock.patch("arx.modules.response._base.record", side_effect=lambda e: self.recorded.append(e)),
            mock.patch.object(contain, "_services_of", side_effect=lambda n: self.services.get(n, [])),
            mock.patch("arx.modules.users.read_groups", side_effect=lambda root="", wanted=None: self.groups),
            mock.patch.object(contain, "_key_files", side_effect=lambda acc, notes=None: list(self.keys)
                              if acc["name"] == "alice" else []),
            mock.patch.object(accounts_lock, "_leaves_no_admin", side_effect=lambda u: self.last_admin),
            mock.patch.object(accounts_lock, "_login_shell", side_effect=lambda u: PW[u][3] == "/bin/bash"),
            mock.patch.object(contain, "_origins_of", side_effect=lambda n, me, now: list(self.origins)),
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
        self.assertIsNone(by["group:docker"]["danger"])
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
        self.assertIn("[x] group:docker", text)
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
            mock.patch.object(actuators.REGISTRY["user_freeze"], "apply",
                              side_effect=lambda rv: self.calls.append(("freeze", rv["slice"])) or True),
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
    def test_the_user_slice_freezes_and_thaws(self):
        from arx.modules.response import freezer
        fs = os.path.join(self.d, "cg")
        os.makedirs(os.path.join(fs, "user.slice", "user-1001.slice"))
        Path(fs, "user.slice", "user-1001.slice", "cgroup.freeze").write_text("0")
        for other in (("user.slice", "user-0.slice"), ("system.slice",)):    # they exist: nothing but the slice
            os.makedirs(os.path.join(fs, *other), exist_ok=True)
            Path(fs, *other, "cgroup.freeze").write_text("0")
        a = actuators.REGISTRY["user_freeze"]
        rv = {"tool": "user_freeze", "uid": 1001, "slice": "user.slice/user-1001.slice"}
        with mock.patch.object(freezer, "CGROUP_FS", fs):
            self.assertTrue(a.apply(rv))
            self.assertEqual(a.applied({}, rv)[0], True)
            self.assertIn("1001", a.revert(rv))
            self.assertEqual(Path(fs, "user.slice", "user-1001.slice", "cgroup.freeze").read_text(), "0")
            for bad in ({**rv, "uid": 0, "slice": "user.slice/user-0.slice"}, {**rv, "slice": "system.slice"},
                        {**rv, "slice": "user.slice/user-1001.slice/../../system.slice"}):
                self.assertFalse(a.apply(bad))     # never the system's processes
            self.assertEqual(Path(fs, "system.slice", "cgroup.freeze").read_text(), "0")
            self.assertEqual(Path(fs, "user.slice", "user-0.slice", "cgroup.freeze").read_text(), "0")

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
            self.assertIn("freeze", ids)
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
                                  lock=mock.MagicMock(), windows=windows, on_window=None)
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


if __name__ == "__main__":
    unittest.main()

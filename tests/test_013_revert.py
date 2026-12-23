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
        for p in (mock.patch.object(actionlog, "read", side_effect=lambda acct=None, since=None, what=(): [
                      a for a in self.log if acct is None or a["who"]["user"] == acct]),
                  mock.patch.object(revert, "still_as_left", side_effect=lambda a: self.left.get(
                      a["logchain"]["seq"], True)),
                  mock.patch.object(revert, "_simulate", side_effect=lambda u: self.sim.get(u.get("package"),
                                                                                             ([], []))),
                  mock.patch.object(actionlog, "_packaged", side_effect=lambda p: p.startswith("/usr/")),
                  mock.patch.object(actionlog, "blob", side_effect=lambda sha: b"x" if sha else None),
                  mock.patch.object(revert, "_would_leave_no_admin", return_value=False),
                  mock.patch("arx.modules.contain.load", return_value={"mallory": {}}),
                  mock.patch("arx.modules.response._base.record", side_effect=self.recorded.append)):
            p.start()
            self.addCleanup(p.stop)

    def plan(self):
        return revert.plan("mallory", now=T0 + 1000)

    def by_what(self, pl):
        return {i["what"]: i for i in pl["items"]}


# ── the plan ─────────────────────────────────────────────────────────────────
class Plan(Isolated):
    def test_strong_and_as_left_is_marked_weak_is_not(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m", "sha256": "a" * 64},
                        {"op": "quarantine", "path": "/tmp/m"}),
                    act(2, "ssh_key_add", {"path": "/root/.ssh/authorized_keys", "fingerprint": "SHA256:f"},
                        {"op": "remove_key", "path": "/root/.ssh/authorized_keys", "fingerprint": "SHA256:f"},
                        sure="weak", why=("near_command",)),
                    act(3, "sudo", {"command": "id"}, None)]
        pl = self.plan()
        by = self.by_what(pl)
        self.assertNotIn("sudo", by)                      # context, nothing to undo by itself
        self.assertTrue(by["exec_file"]["default"])
        self.assertFalse(by["ssh_key_add"]["default"])
        self.assertTrue(any("débil" in w for w in by["ssh_key_add"]["warnings"]))

    def test_what_someone_else_changed_since_is_said_and_not_marked(self):
        self.log = [act(1, "file_write", {"path": "/etc/cron.d/x", "sha256_after": "b" * 64},
                        {"op": "restore", "path": "/etc/cron.d/x", "blob": "c" * 64}),
                    act(2, "file_write", {"path": "/etc/cron.d/x", "sha256_after": "d" * 64},
                        {"op": "restore", "path": "/etc/cron.d/x", "blob": "b" * 64}, user="ana")]
        it = self.by_what(self.plan())["file_write"]
        self.assertFalse(it["default"])
        self.assertTrue(any("ana" in w for w in it["warnings"]), it["warnings"])
        self.left = {1: False}
        self.log = self.log[:1]
        it = self.by_what(self.plan())["file_write"]
        self.assertFalse(it["default"])                   # changed with no record of who

    def test_one_item_per_object_put_back_as_before_the_first_action(self):
        self.log = [act(1, "file_create", {"path": "/etc/cron.d/x"}, {"op": "quarantine", "path": "/etc/cron.d/x"}),
                    act(2, "file_write", {"path": "/etc/cron.d/x"}, {"op": "restore", "path": "/etc/cron.d/x",
                                                                       "blob": "e" * 64})]
        pl = self.plan()
        self.assertEqual(len(pl["items"]), 1)
        self.assertEqual((pl["items"][0]["undo"]["op"], pl["items"][0]["history"]), ("quarantine", 2))

    def test_a_package_s_file_arx_s_own_and_a_missing_copy(self):
        self.log = [act(1, "file_write", {"path": "/usr/lib/x.so"}, {"op": "restore", "path": "/usr/lib/x.so",
                                                                       "blob": "f" * 64}),
                    act(2, "file_create", {"path": "/etc/y"}, {"op": "quarantine", "path": "/etc/y"}, arx=True),
                    act(3, "file_write", {"path": "/etc/z"}, {"op": "restore", "path": "/etc/z", "blob": None})]
        items = {i["object"]["path"]: i for i in self.plan()["items"]}
        self.assertFalse(items["/usr/lib/x.so"]["default"])
        self.assertFalse(items["/etc/y"]["default"])
        self.assertFalse(items["/etc/z"]["available"])

    def test_packages_say_what_they_take_and_what_needs_them(self):
        self.log = [act(1, "package_install", {"package": "miner", "version": "1"}, {"op": "remove", "package": "miner"}),
                    act(2, "package_install", {"package": "libx", "version": "2"}, {"op": "remove", "package": "libx"}),
                    act(3, "package_upgrade", {"package": "web", "version": "3"},
                        {"op": "install_version", "package": "web", "version": "1"})]
        self.log.append(act(4, "package_install", {"package": "core", "version": "1"},
                            {"op": "remove", "package": "core"}))
        self.sim = {"libx": (["app"], []), "web": (None, []), "core": ([], ["app2"])}
        items = {i["object"]["package"]: i for i in self.plan()["items"]}
        self.assertTrue(items["miner"]["default"])
        self.assertFalse(items["libx"]["default"])
        self.assertTrue(any("app" in w for w in items["libx"]["warnings"]))
        self.assertFalse(items["web"]["available"])         # that version is gone
        self.assertFalse(items["core"]["available"])        # others need it
        self.assertIn("app2", items["core"]["why_not"])

    def test_the_last_administrator_and_an_account_still_free(self):
        self.log = [act(1, "group_add", {"account": "ana", "group": "sudo"},
                        {"op": "group_remove", "account": "ana", "group": "sudo"})]
        with mock.patch.object(revert, "_would_leave_no_admin", return_value=True), \
                mock.patch("arx.modules.contain.load", return_value={}):
            pl = self.plan()
        self.assertFalse(pl["items"][0]["default"])
        self.assertTrue(any("contenida" in n for n in pl["notes"]))

    def test_a_changed_password_is_locked_since_the_one_before_is_not_kept(self):
        self.log = [act(1, "password_change", {"account": "ana"}, None)]
        it = self.plan()["items"][0]
        self.assertEqual((it["undo"]["op"], it["undo"]["account"]), ("lock_account", "ana"))
        self.assertIn("nueva", it["text"])

    def test_what_was_reverted_is_not_listed_again(self):
        self.log = [act(7, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"})]
        revert._save({"mallory": {"items": [{"id": "a7", "ok": True}]}})
        self.assertEqual(self.plan()["items"], [])


# ── doing it ─────────────────────────────────────────────────────────────────
class Applying(Isolated):
    def setUp(self):
        super().setUp()
        self.calls = []
        kept = quarantine.Kept("/v/q-1-x")
        for p in (mock.patch.object(quarantine, "quarantine_file", side_effect=lambda p, **k: self.calls.append(
                      ("quarantine", p, k.get("remove", True))) or kept),
                  mock.patch.object(quarantine, "restore_quarantined", return_value="restaurado"),
                  mock.patch.object(actionlog, "note_arx")):
            p.start()
            self.addCleanup(p.stop)
        for tool in ("file_restore", "key_line", "unit_state", "pkg_revert", "gpasswd", "gpasswd_back",
                     "account_entry", "port_stop", "ctr_state"):
            p = mock.patch.object(actuators.REGISTRY[tool], "apply",
                                  side_effect=lambda rv, t=tool: self.calls.append((t, rv.get("op") or
                                                                                    rv.get("verb"))) or True)
            p.start()
            self.addCleanup(p.stop)

    def test_each_kind_goes_to_its_tool_with_a_copy_first_and_into_arx_undo(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"}),
                    act(2, "file_write", {"path": "/etc/cron.d/x"}, {"op": "restore", "path": "/etc/cron.d/x",
                                                                       "blob": "a" * 64}),
                    act(3, "service_create", {"unit": "x.service", "path": "/etc/systemd/system/x.service"},
                        {"op": "disable_quarantine", "unit": "x.service", "path": "/etc/systemd/system/x.service"}),
                    act(4, "package_install", {"package": "miner", "version": "1"},
                        {"op": "remove", "package": "miner"}),
                    act(5, "port_open", {"port": 4444}, {"op": "stop_and_block", "port": 4444, "pid": 99}),
                    act(6, "container_start", {"id": "a" * 64}, {"op": "stop_container", "id": "a" * 64})]
        pl = self.plan()
        with mock.patch.object(revert, "_run", return_value=(True, "")), \
                mock.patch.object(revert, "_pkg_version", return_value="1"), \
                mock.patch("os.path.lexists", side_effect=lambda p: str(p).startswith("/etc/")):
            rep = revert.apply(pl, revert.chosen(pl, None)[0], "mauricio", now=T0 + 2000)
        self.assertTrue(all(d["ok"] for d in rep["done"]), rep)
        tools = [c[0] for c in self.calls]
        for t in ("file_restore", "unit_state", "pkg_revert", "port_stop", "ctr_state"):
            self.assertIn(t, tools)
        self.assertIn(("quarantine", "/etc/cron.d/x", False), self.calls)      # the forensic copy, kept in place
        self.assertGreaterEqual(len(blocking.undoable()), 4)
        self.assertEqual(self.recorded[-1]["kind"], "account_reverted")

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

    def test_changed_between_the_plan_and_now_is_not_done(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"})]
        pl = self.plan()
        self.left = {1: False}
        rep = revert.apply(pl, revert.chosen(pl, None)[0], "m", now=T0)
        self.assertFalse(rep["done"][0]["ok"])
        self.assertNotIn("quarantine", [c[0] for c in self.calls if c[2]])

    def test_sudoers_put_back_only_if_sudo_parses(self):
        self.log = [act(1, "sudo_change", {"path": "/etc/sudoers.d/x"}, {"op": "restore", "path": "/etc/sudoers.d/x",
                                                                           "blob": "a" * 64})]
        pl = self.plan()
        with mock.patch.object(revert, "_run", return_value=(False, "parse error")), \
                mock.patch("arx.runcmd.tool", return_value="/usr/sbin/visudo"), \
                mock.patch.object(actuators.REGISTRY["file_restore"], "revert", return_value="ok") as back:
            rep = revert.apply(pl, revert.chosen(pl, None)[0], "m", now=T0)
        self.assertFalse(rep["done"][0]["ok"])
        back.assert_called_once()

    def test_undo_keeps_what_could_not_be_put_back(self):
        self.log = [act(1, "exec_file", {"path": "/tmp/m"}, {"op": "quarantine", "path": "/tmp/m"}),
                    act(2, "file_create", {"path": "/tmp/n"}, {"op": "quarantine", "path": "/tmp/n"})]
        pl = self.plan()
        revert.apply(pl, revert.chosen(pl, None)[0], "m", now=T0)
        with mock.patch.object(quarantine, "restore_quarantined", side_effect=["restaurado", "no"]):
            out = revert.undo_all("mallory", "m")
        self.assertEqual(sorted(ok for _i, ok, _m in out), [False, True])
        self.assertEqual(len(revert.load()["mallory"]["items"]), 1)


# ── the tools ────────────────────────────────────────────────────────────────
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
            rc, out = self.run_cli("mallory", do_apply=True, yes=True, authorize=lambda p, a: "ana", cfg=cfg)
        self.assertEqual(rc, 1)
        ap.assert_not_called()
        self.assertIn("segunda cuenta", out)


if __name__ == "__main__":
    unittest.main()

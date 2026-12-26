"""0.1.3 · the system operator (decision 7): its role, its work window in the gate, and what a window may hold."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import time  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx import accounts  # noqa: E402
from arx.modules import selfprotect, workwin  # noqa: E402


class TheRole(unittest.TestCase):
    def test_an_operator_reads_and_opens_its_window_and_nothing_else(self):
        op = {"name": "ana", "role": "operator", "status": "active", "perms": ["decide", "maintain", "configure"]}
        self.assertEqual(accounts.perms_of(op), {"read", "window"})
        for perm in ("decide", "maintain", "configure", "operate"):
            self.assertNotIn(perm, accounts.perms_of(op))
        self.assertEqual(accounts.perms_of({"role": "admin", "status": "active"}), set(accounts.PERMS))
        self.assertIn("window", accounts.CRITICAL)        # opening one loosens: the key, if the account has one

    def test_who_manages_an_operator(self):
        op = {"name": "ana", "role": "operator"}
        self.assertTrue(accounts.can_manage({"name": "boss", "role": "superadmin"}, op))
        self.assertTrue(accounts.can_manage({"name": "adm", "role": "admin"}, op))
        self.assertFalse(accounts.can_manage({"name": "sub", "role": "subadmin"}, op))
        self.assertFalse(accounts.can_manage(op, {"name": "x", "role": "operator"}))
        self.assertEqual(accounts.ROLES[-1], "operator")   # the one who can least

    def test_its_chat_is_its_own(self):
        d = {"accounts": {"ana": {"name": "ana", "role": "operator", "status": "active"}},
             "channels": {"telegram:42": "ana"}}
        with mock.patch.object(accounts, "load", return_value=d):
            self.assertEqual(accounts.channel_account("telegram:42"), "ana")


class WhatAWindowHolds(unittest.TestCase):
    def ok(self, **scope):
        return workwin.check_request({"reason": "impresora de recepción", "seconds": 3600,
                                      "scope": {"units": [], "paths": [], "packages": [], **scope}})

    def test_reason_time_and_scope(self):
        self.assertEqual(workwin.check_request({"reason": "corto", "seconds": 3600})["error"], "reason")
        self.assertEqual(workwin.check_request({"reason": "impresora nueva", "seconds": 9 * 3600})["error"],
                         "duration")
        self.assertEqual(workwin.check_request({"reason": "impresora nueva", "seconds": 60})["error"], "duration")
        spec = self.ok(units=["cups.service", "php8.2-*", "b*"], paths=["/opt/facturas/"],
                       packages=["@upgrades", "printer-driver-*", "ax*"])
        self.assertNotIn("error", spec)
        self.assertEqual(spec["scope"]["paths"], ["/opt/facturas"])

    def test_what_is_never_in_a_window(self):
        for scope, err in (({"paths": ["/etc"]}, "path_broad"), ({"paths": ["/"]}, "path_broad"),
                           ({"paths": ["/etc/arx/x"]}, "path_never"), ({"paths": ["/etc/sudoers.d/ops"]}, "path_never"),
                           ({"paths": ["/etc/ssh/sshd_config.d"]}, "path_never"),
                           ({"paths": ["/home/ana/.ssh/authorized_keys"]}, "path_never"),
                           ({"paths": ["/etc/pam.d"]}, "path_never"), ({"paths": ["/boot/grub"]}, "path_never"),
                           ({"units": ["arx.service"]}, "unit_never"), ({"units": ["a b"]}, "unit"),
                           ({"units": ["a*"]}, "unit_never"), ({"units": ["ARX-gate.service"]}, "unit_never"),
                           ({"packages": ["arx"]}, "package_never"), ({"packages": ["*"]}, "package"),
                           ({"packages": ["ar*"]}, "package_never"), ({"packages": ["arxlab"]}, "package_never"),
                           ({"paths": ["relative/x"]}, "path"), ({"paths": ["/usr/lib"]}, "path_never"),
                           ({"paths": ["/srv/web/.ssh"]}, "path_never")):
            self.assertEqual(self.ok(**scope).get("error"), err, scope)

    def test_the_second_factor_is_for_exactly_this_window(self):
        a = self.ok(paths=["/opt/facturas"])
        b = self.ok(paths=["/opt/otra"])
        self.assertNotEqual(workwin.grant_action(a), workwin.grant_action(b))
        self.assertEqual(workwin.grant_action(a), workwin.grant_action(dict(a)))
        self.assertEqual(workwin.parse_duration("2h"), 7200)
        self.assertIsNone(workwin.parse_duration("9h"))


def _keeper():
    k = selfprotect.Keeper.__new__(selfprotect.Keeper)
    k.windows, k.grants, k.events, k.lock = [], {}, [], threading.Lock()
    k.unlocked_until, k.last_window, k.sg, k.word = 0.0, 0.0, None, None
    return k


def _grant(k, account="ana", perm="window", op="x", full=True, pid=100):
    tok = f"t{len(k.grants)}"
    k.grants[tok] = {"account": account, "perm": perm, "op": op, "full": full, "pid": pid, "exp": time.time() + 60,
                     "start": (selfprotect._stat(pid) or (None, None))[1], "spent": False, "channel": "local", "factor": "totp"}
    return tok


class TheGateKeepsTheWindows(unittest.TestCase):
    REQ = {"reason": "impresora de recepción", "seconds": 3600, "scope": {"units": ["cups.service"]}}

    def setUp(self):
        self.k = _keeper()
        p = mock.patch.object(selfprotect, "_session_of", side_effect=lambda pid, fd=None: self.sessions.get(pid))
        p.start()
        self.addCleanup(p.stop)
        self.sessions = {100: (1001, 7), 200: (1001, 8)}

    def _open(self, pid=100, account="ana", **extra):
        spec = workwin.check_request(self.REQ)
        tok = _grant(self.k, account=account, op=accounts._slug(workwin.grant_action(spec)), pid=pid)
        return self.k._work_open({**self.REQ, "grant": tok, **extra}, pid)

    def test_it_belongs_to_the_session_that_opened_it(self):
        r = self._open()
        self.assertTrue(r["ok"], r)
        w = self.k.windows[-1]
        self.assertEqual((w["kind"], w["account"], w["loginuid"], w["ses"]), ("work", "ana", 1001, 7))
        self.assertEqual(w["scope"]["units"], ["cups.service"])
        self.assertIn("work_window_opened", [e["action"] for e in self.k.events])

    def test_its_time_is_the_one_since_boot_not_the_wall_clock(self):
        from arx.modules import opwrites
        self._open()
        w, wall, boot = self.k.windows[-1], time.time(), opwrites.boot_now()
        self.assertTrue(selfprotect._window_record_live(w, wall + 90 * 86400))      # the wall clock jumps ahead
        self.assertAlmostEqual(selfprotect._window_wall_until(w, wall + 1000), wall + 1000 + w["b_until"] - boot, delta=2)
        with mock.patch.object(opwrites, "boot_now", return_value=w["b_until"] + 1):
            self.assertFalse(selfprotect._window_record_live(w, wall - 86400))      # and back: it does not live on
            self.assertLessEqual(selfprotect._window_wall_until(w, wall - 86400), wall - 86400)

    def test_what_it_writes_is_looked_at_as_always(self):
        from arx.modules import opwrites
        self._open()
        ops = opwrites.Tracker.__new__(opwrites.Tracker)
        ops.keeper = self.k
        self.assertEqual(ops.windows(time.time()), [])          # nothing it writes counts as written with Arx's window
        self.k.windows.append({**self.k.windows[-1], "kind": None, "account": "mauricio"})
        self.assertEqual([w["account"] for w in ops.windows(time.time())], ["mauricio"])

    def test_without_a_pass_for_exactly_this_window_nothing_opens(self):
        tok = _grant(self.k, op="window-open-otherhash")
        self.assertEqual(self.k._work_open({**self.REQ, "grant": tok}, 100)["why"], "grant")
        tok = _grant(self.k, perm="decide", op=accounts._slug(workwin.grant_action(workwin.check_request(self.REQ))))
        self.assertEqual(self.k._work_open({**self.REQ, "grant": tok}, 100)["why"], "grant")
        tok = _grant(self.k, full=False, op=accounts._slug(workwin.grant_action(workwin.check_request(self.REQ))))
        self.assertEqual(self.k._work_open({**self.REQ, "grant": tok}, 100)["why"], "grant")
        self.assertEqual(self.k.windows, [])

    def test_without_an_audit_session_it_is_refused(self):
        self.sessions = {}
        self.assertEqual(self._open()["why"], "session")

    def test_one_per_account(self):
        self._open()
        self._open()
        works = [w for w in self.k.windows if w.get("kind") == "work"]
        self.assertEqual(len(works), 2)
        self.assertEqual(works[0]["closed_by"], "another")
        self.assertLessEqual(works[0]["until"], time.time())

    def test_closing_from_the_session_or_with_a_pass_and_never_from_another_session(self):
        self._open()
        self.assertFalse(self.k._work_close({}, 200)["ok"])           # same uid, another session
        self.assertTrue(self.k._work_close({}, 100)["ok"])            # its own session
        self._open()
        tok = _grant(self.k, account="sec", perm="decide", pid=300)
        self.assertTrue(self.k._work_close({"grant": tok}, 300)["ok"])
        self._open()
        self.assertFalse(self.k._work_close({"grant": _grant(self.k, account="luis", pid=300)}, 300)["ok"])
        self.assertTrue(self.k._work_close({"grant": _grant(self.k, account="ana", pid=300)}, 300)["ok"])

    def test_the_arx_window_and_the_work_windows_live_apart(self):
        self._open()
        self.k._unlock_until(0.0, 100, "lock")
        self.assertGreater(self.k.windows[-1]["until"], time.time())    # closing Arx's window leaves it open
        r = self.k._lock_window_of(1001, 7, 100)                        # containing the account closes it
        self.assertTrue(r["closed"])
        self.assertEqual(self.k.windows[-1]["closed_by"], "contained")

    def test_it_ends_with_its_session_and_opens_no_valuable_tree(self):
        with mock.patch.object(selfprotect, "_session_anchor", return_value={"anchor": [4242, 99]}):
            self._open()
        w = self.k.windows[-1]
        self.assertEqual(w["anchor"], [4242, 99])
        kc = mock.Mock()
        with mock.patch.object(selfprotect, "_session_alive", return_value=True):
            self.k._valuable_windows(kc)
        self.assertEqual(kc.set_valuable_windows.call_args[0][0], [])          # never a door to the trees
        self.assertIsNone(w["closed_by"])
        with mock.patch.object(selfprotect, "_session_alive", return_value=False):
            self.k._valuable_windows(kc)
        self.assertEqual(w["closed_by"], "session_ended")
        self.assertLessEqual(w["until"], time.time())

    def test_taking_back_an_accounts_codes_closes_its_work_window(self):
        self._open()
        out = self.k._revoke_with({"ana"})
        self.assertTrue(out.get("window"))
        self.assertEqual(self.k.windows[-1]["closed_by"], "codes_revoked")

    def test_the_officer_confirms_it_is_that_person(self):
        self._open()
        wid = self.k.windows[-1]["id"]
        self.assertFalse(self.k._work_confirm({"id": wid, "grant": _grant(self.k, perm="window")}, 100)["ok"])
        self.assertTrue(self.k._work_confirm({"id": wid, "grant": _grant(
            self.k, account="sec", perm="decide", op=accounts._slug(workwin.confirm_action(wid)))}, 100)["ok"])
        self.assertEqual(self.k.windows[-1]["confirmed"], "sec")


if __name__ == "__main__":
    unittest.main()


class TheAlertCarriesContain(unittest.TestCase):
    """An alert about an account that can take the server carries «contain the account», always with the code."""

    def _offers(self, kind, sev="high", outcome=None, **target):
        from arx.modules import actions
        return [o["action"] for o in actions.offers({"kind": kind, "sev": sev, "detail": "x",
                                                     "target": {"user": "bob", **target}},
                                                    {"fp": "f1", **(outcome or {})})]

    def test_which_alerts(self):
        self.assertEqual(self._offers("account_level_changed", level=3, previous=1)[0], "contain")
        self.assertNotIn("contain", self._offers("account_level_changed", sev="info", level=1, previous=3))
        self.assertNotIn("contain", self._offers("account_level_changed", level=1, previous=3))
        self.assertEqual(self._offers("account_new_powerful")[0], "contain")
        self.assertEqual(self._offers("account_new_powerful", outcome={"pending_id": "p1"})[:2],
                         ["contain", "authorize"])   # the first thing one wants
        self.assertNotIn("contain", self._offers("account_new_powerful", sev="low"))
        self.assertEqual(self._offers("work_window_opened", sev="med", window="ab12cd34")[:2], ["contain", "work_close"])
        self.assertNotIn("work_close", self._offers("account_new_powerful", window="ab12cd34"))
        self.assertNotIn("contain", self._offers("account_new", sev="low"))
        self.assertNotIn("contain", self._offers("port_scan"))

    def test_always_with_the_code_and_it_applies_the_plan(self):
        from arx.modules import actions, contain
        entry = {"action": "contain", "ref": "bob"}
        self.assertTrue(actions.needs_code(entry))
        self.assertEqual(actions.perm_for(entry), "decide")
        with mock.patch.object(actions, "peek", return_value=dict(entry)), \
                mock.patch.object(actions, "_take", return_value=dict(entry)), \
                mock.patch("arx.modules.response.record"), \
                mock.patch.object(contain, "chat", return_value=(True, "Cuenta bob contenida")) as t:
            self.assertFalse(actions.execute("tok", "telegram:sec")[0])          # without the code, nothing
            t.assert_not_called()
            ok, msg = actions.execute("tok", "telegram:sec", code_ok=True)
        self.assertTrue(ok)
        self.assertEqual(msg, "Cuenta bob contenida")
        self.assertEqual(t.call_args[0][:3], ("bob", "button", "telegram:sec"))
        with mock.patch.object(actions, "peek", return_value=dict(entry)), \
                mock.patch.object(actions, "_take", return_value=dict(entry)), \
                mock.patch("arx.modules.response.record"), \
                mock.patch.object(contain, "chat", return_value=(False, "No se cambió nada.")):
            self.assertEqual(actions.execute("tok", "telegram:sec", code_ok=True), (False, "No se cambió nada."))


class TheCloseButton(unittest.TestCase):
    def test_it_hardens_so_no_code_and_the_gate_closes_it_for_the_guardian(self):
        from arx.modules import actions
        entry = {"action": "work_close", "ref": "ab12cd34"}
        self.assertFalse(actions.needs_code(entry))
        self.assertEqual(actions.perm_for(entry), "read")   # whose window it is decides, when it is done
        with mock.patch.object(actions, "peek", return_value=dict(entry)), \
                mock.patch.object(actions, "_take", return_value=dict(entry)), \
                mock.patch("arx.modules.response.record"), \
                mock.patch.object(selfprotect, "ask_gate", return_value={"ok": True}) as g:
            ok, msg = actions.execute("tok", "telegram:sec")
        self.assertTrue(ok)
        self.assertIn("ab12cd34 cerrada", msg)
        self.assertEqual(g.call_args[0][0], {"op": "work_close", "id": "ab12cd34", "by": "telegram:sec"})

    def test_only_the_guardian_and_only_a_named_window(self):
        k = _keeper()
        with mock.patch.object(selfprotect, "_session_of", return_value=None):
            for pid, req, closed in ((500, {"id": "w1", "by": "telegram:sec"}, False),
                                     (400, {"by": "telegram:sec"}, False),
                                     (400, {"id": "w1", "by": "telegram:sec <b>"}, True)):
                k.windows = [{"kind": "work", "id": "w1", "account": "ana", "loginuid": 1001, "ses": 7,
                              "since": time.time(), "until": time.time() + 600, "closed_by": None}]
                with mock.patch.object(selfprotect, "is_service", side_effect=lambda p: p == 400):
                    r = k._work_close(req, pid)
                self.assertEqual(r["ok"], closed, (pid, req))
        self.assertEqual(k.windows[0]["closed_by"], "telegram:secb")


class WhatSecurityIsTold(unittest.TestCase):
    NOW = 1_800_100_000.0

    def _win(self, **kw):
        return {"kind": "work", "id": "ab12cd34", "account": "ana", "loginuid": 1001, "ses": 7,
                "since": self.NOW - 3600, "until": self.NOW + 600, "reason": "impresora de recepción",
                "scope": {"units": ["cups.service"], "paths": [], "packages": []}, "closed_by": None, **kw}

    def setUp(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for p in (mock.patch.object(workwin, "_unix_user", lambda uid: {1001: "ana", 1002: "luis"}.get(uid)),
                  mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}),
                  mock.patch.object(workwin, "_session_origin", return_value=None),
                  mock.patch.object(workwin, "_logins", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        workwin._summaries.clear()
        self.addCleanup(workwin._summaries.clear)

    def _acts(self):
        mine = {"loginuid": 1001, "ses": 7, "user": "ana"}
        return [{"what": "service_cmd", "who": mine, "when": {"t": self.NOW - 3000}, "certainty": "strong",
                 "object": {"unit": "cups.service"}},
                {"what": "package_install", "who": mine, "when": {"t": self.NOW - 2000}, "certainty": "strong",
                 "object": {"package": "printer-driver-x"}},
                {"what": "file_write", "who": mine, "when": {"t": self.NOW - 1000}, "certainty": "weak",
                 "object": {"path": "/etc/cups/printers.conf"}},
                {"what": "file_write", "who": {**mine, "ses": 8}, "when": {"t": self.NOW - 900}, "certainty": "strong",
                 "object": {"path": "/etc/other"}},                                      # another session
                {"what": "sudo", "who": mine, "when": {"t": self.NOW - 7200}, "certainty": "strong",
                 "object": {"command": "id"}}]                                            # before the window

    def test_the_opening_is_said_with_who_why_and_the_scope(self):
        with mock.patch.object(workwin, "windows", return_value=[self._win()]):
            fs = workwin.findings(self.NOW)
        self.assertEqual([f["kind"] for f in fs], ["work_window_opened"])
        f = fs[0]
        self.assertEqual((f["sev"], f["target"]["user"], f["fp_key"]), ("med", "ana", "work_window_opened|ab12cd34"))
        self.assertIn("impresora de recepción", f["detail"])
        self.assertIn("1 unidad(es)", f["detail"])
        from arx.modules import guard
        self.assertTrue(guard._account_push(f))

    def test_the_summary_says_what_its_session_did_and_never_a_path(self):
        from arx.modules import actionlog
        from arx.modules.response import findings_store
        w = self._win(until=self.NOW - 60, closed_by="session")
        found = {"x": {"sev": "high", "kind": "listen_ports", "first_seen": self.NOW - 1500},
                 "y": {"sev": "high", "kind": "listen_ports", "first_seen": self.NOW - 9000},
                 "z": {"sev": "med", "kind": "integrity", "first_seen": self.NOW - 1500}}
        with mock.patch.object(workwin, "windows", return_value=[w]), \
                mock.patch.object(actionlog, "read", return_value=self._acts()), \
                mock.patch.object(findings_store, "load_findings", return_value=found):
            fs = workwin.findings(self.NOW)
        self.assertEqual([f["kind"] for f in fs], ["work_window_closed"])
        text = fs[0]["detail"]
        for want in ("cerrada desde su sesión", "Su sesión hizo 3 acción(es)", "unidades 1", "paquetes 1",
                     "ficheros sensibles 1", "0 de esa sesión, 1 no", "arx users actions ana"):
            self.assertIn(want, text)
        for never in ("/etc/cups", "printer-driver", "cups.service", "/etc/other"):
            self.assertNotIn(never, text)

    def test_said_once_and_not_again_a_day_later(self):
        from arx.modules import actionlog
        w = self._win(until=self.NOW - 60, closed_by="contained")
        with mock.patch.object(workwin, "windows", return_value=[w]), \
                mock.patch.object(actionlog, "read", return_value=[]) as rd, \
                mock.patch("arx.modules.response.findings_store.load_findings", return_value={}):
            a = workwin.findings(self.NOW)
            b = workwin.findings(self.NOW + 10)
            self.assertEqual(rd.call_count, 1)                      # summed up once
            self.assertEqual(a[0]["fp_key"], b[0]["fp_key"])
            self.assertIn("se contuvo la cuenta", a[0]["detail"])
            self.assertIn("no hizo nada", a[0]["detail"])
            self.assertEqual(workwin.findings(self.NOW + workwin.SUMMARY_KEEP_S), [])

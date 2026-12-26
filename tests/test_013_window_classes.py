"""0.1.3 · what a work window's session did, by class (A attack, B dangerous, C work, D not its own), the signals of a
stolen account when it opens, and reviewing and accepting on the server. Nothing is accepted by itself and no
detection is turned off."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import io  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

from arx import accounts  # noqa: E402
from arx.modules import actionlog, guard, response, workwin  # noqa: E402

NOW = 1_800_100_000.0
MINE = {"loginuid": 1001, "ses": 7}


def _win(**kw):
    return {"kind": "work", "id": "ab12cd34", "account": "ana", "loginuid": 1001, "ses": 7, "since": NOW - 3600,
            "until": NOW + 600, "reason": "impresora de recepción", "scope": {"units": [], "paths": [], "packages": []},
            "closed_by": None, "confirmed": None, **kw}


def _act(what, **obj):
    return {"what": what, "who": {**MINE, "user": "ana"}, "when": {"t": NOW - 1000}, "certainty": "strong",
            "object": obj}


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        for q in (mock.patch.object(workwin, "_unix_user", lambda uid: {1001: "ana"}.get(uid)),
                  mock.patch.object(workwin, "_proc_session", return_value=None),
                  mock.patch.object(workwin, "_session_origin", return_value=None),
                  mock.patch.object(workwin, "_logins", return_value=[])):
            q.start()
            self.addCleanup(q.stop)
        workwin._summaries.clear()
        self.addCleanup(workwin._summaries.clear)


class TheClasses(Isolated):
    def cls(self, f, acts=(), **w):
        return workwin.classify(f, _win(**w), list(acts))

    def test_not_its_session_is_as_always(self):
        self.assertEqual(self.cls({"kind": "listen_ports", "target": {"loginuid": 1001, "ses": 8}}), "D")
        self.assertEqual(self.cls({"kind": "integrity", "target": {"file": "nginx"}}), "D")   # nothing ties it

    def test_an_attack_is_an_attack(self):
        self.assertEqual(self.cls({"kind": "reverse_shell", "target": dict(MINE)}), "A")
        self.assertEqual(self.cls({"kind": "c2_contact", "target": dict(MINE)}), "A")
        self.assertEqual(self.cls({"kind": "dns_tunnel", "target": dict(MINE)}), "A")   # not in the table

    def test_what_is_dangerous(self):
        for f in ({"kind": "suid_new", "target": dict(MINE)},
                  {"kind": "listen_ports", "target": {**MINE, "exposed": "all"}},
                  {"kind": "unexpected_exec", "target": {**MINE, "uid": 0}},
                  {"kind": "unexpected_exec", "target": dict(MINE)},                  # who it runs as is not known
                  {"kind": "account_level_changed", "target": {**MINE, "level": 3}},
                  {"kind": "integrity", "target": {**MINE, "file": "sudoers"}},
                  {"kind": "integrity", "target": {**MINE, "file": "logrotate"}},     # every group is persistence
                  {"kind": "protected_modified", "target": {**MINE, "path": "/etc/ssh/sshd_config"}}):
            self.assertEqual(self.cls(f), "B", f)

    def test_a_tunnel_raw_packets_or_a_new_address_are_dangerous(self):
        for kind in ("net_tunnel", "raw_socket", "box_address"):
            self.assertEqual(self.cls({"kind": kind, "sev": "med", "target": dict(MINE)}), "B", kind)
            self.assertEqual(self.cls({"kind": kind, "sev": "med", "target": {"loginuid": 1001, "ses": 8}}), "D", kind)

    def test_what_is_work(self):
        for f in ({"kind": "listen_ports", "target": {**MINE, "exposed": "127.0.0.1"}},
                  {"kind": "unexpected_exec", "target": dict(MINE), "provenance": {"verified": True}},
                  {"kind": "unexpected_exec", "target": {**MINE, "uid": 1001}},
                  {"kind": "account_level_changed", "target": {**MINE, "level": 2}},
                  {"kind": "account_new", "target": dict(MINE)},
                  {"kind": "protected_modified", "target": {**MINE, "path": "/etc/cups/printers.conf"}}):
            self.assertEqual(self.cls(f), "C", f)

    def test_a_unit_it_changed_is_work_and_one_it_made_is_not(self):
        f = {"kind": "services", "item": "cups.service"}
        with mock.patch.object(workwin, "_unit_of_package", return_value=True):
            self.assertEqual(self.cls(f, [_act("service_cmd", unit="cups.service")]), "C")
            self.assertEqual(self.cls(f, [_act("service_create", unit="cups.service"),
                                          _act("service_cmd", unit="cups.service")]), "B")
        with mock.patch.object(workwin, "_unit_of_package", return_value=False):    # made before, started now
            self.assertEqual(self.cls(f, [_act("service_cmd", unit="cups.service")]), "B")

    def test_the_unit_of_a_package_is_the_one_that_runs(self):
        from arx.modules import contain, pkgdb
        d = tempfile.mkdtemp(dir=self.d)
        with mock.patch.object(workwin, "UNIT_DIRS_FIRST", (d,)), \
                mock.patch.object(contain, "_packaged_unit", side_effect=lambda u: u in ("cups.service", "x@.service")), \
                mock.patch.object(pkgdb, "owner", return_value=None):
            self.assertTrue(workwin._unit_of_package("cups.service"))
            self.assertTrue(workwin._unit_of_package("x@tty1.service"))
            self.assertFalse(workwin._unit_of_package("own.service"))
            open(os.path.join(d, "cups.service"), "w", encoding="utf-8").close()   # one of the same name, before it
            self.assertFalse(workwin._unit_of_package("cups.service"))

    def test_whose_by_the_process_or_by_what_it_did(self):
        f = {"kind": "unexpected_exec", "target": {"pid": 4242, "uid": 1001}}
        with mock.patch.object(workwin, "_proc_session", return_value=(1001, 7)):
            self.assertEqual(self.cls(f), "C")
        with mock.patch.object(workwin, "_proc_session", return_value=(1001, 9)):
            self.assertEqual(self.cls(f), "D")
        g = {"kind": "protected_modified", "target": {"path": "/etc/cups/printers.conf"}}
        self.assertEqual(self.cls(g, [_act("file_write", path="/etc/cups/printers.conf")]), "C")
        self.assertEqual(self.cls(g, [_act("file_write", path="/etc/other.conf")]), "D")

    def test_out_of_its_scope_is_as_always(self):
        f = {"kind": "services", "item": "cups.service"}
        acts = [_act("service_cmd", unit="cups.service"), _act("service_cmd", unit="nginx.service")]
        scope = {"units": ["cups*"], "paths": [], "packages": []}
        with mock.patch.object(workwin, "_unit_of_package", return_value=True):
            self.assertEqual(self.cls(f, acts, scope=scope), "C")
            self.assertEqual(self.cls({"kind": "services", "item": "nginx.service"}, acts, scope=scope), "D")


class TheSweep(Isolated):
    def _sweep(self, fs, w=None):
        outs = [{"fp": f"fp{i}", "new": True} for i in range(len(fs))]
        with mock.patch.object(workwin, "windows", return_value=[w or _win()]), \
                mock.patch.object(actionlog, "read", return_value=[]):
            workwin.classify_sweep(fs, outs, NOW)
        return outs

    def test_work_goes_into_the_summary_and_danger_is_said_at_once(self):
        c = {"kind": "listen_ports", "sev": "high", "detail": "puerto 631", "target": {**MINE, "exposed": "127.0.0.1"}}
        b = {"kind": "suid_new", "sev": "high", "detail": "suid nuevo", "target": dict(MINE)}
        d = {"kind": "listen_ports", "sev": "high", "detail": "otro", "target": {"loginuid": 1002, "ses": 3}}
        outs = self._sweep([c, b, d])
        self.assertEqual(outs[0].get("windowed"), "ab12cd34")
        self.assertNotIn("windowed", outs[1])
        self.assertEqual(b["window_class"], "B")
        self.assertTrue(guard._account_push(b))
        self.assertIn("en la ventana de trabajo ab12cd34 de ana", b["detail"])
        self.assertNotIn("windowed", outs[2])
        self.assertEqual(d["detail"], "otro")
        items = workwin.load_state()["ab12cd34"]["items"]
        self.assertEqual({fp: i["cls"] for fp, i in items.items()}, {"fp0": "C", "fp1": "B"})

    def test_what_it_did_on_the_network_is_said_at_once_and_is_not_proposed(self):
        fs = [{"kind": k, "sev": "med", "detail": k, "target": dict(MINE)} for k in ("net_tunnel", "raw_socket", "box_address")]
        for f, out in zip(fs, self._sweep(fs)):
            self.assertNotIn("windowed", out)
            self.assertTrue(guard._account_push(f), f["kind"])
        from arx import i18n
        self.addCleanup(i18n.set_lang, "es")
        for lang, want in (("es", "3 peligroso(s), 0 tratado(s) como ataque"), ("en", "3 dangerous")):
            i18n.set_lang(lang)
            with mock.patch.object(actionlog, "read", return_value=[]):
                self.assertIn(want, workwin.summary(_win(until=NOW - 60, closed_by="session"),
                                                    workwin.load_state()["ab12cd34"]))

    def test_with_signals_nobody_confirmed_the_work_is_said_too(self):
        workwin._update(lambda d: d.update({"ab12cd34": {**workwin._record(_win()), "signals": ["new_origin"]}}))
        c = {"kind": "listen_ports", "sev": "high", "detail": "p", "target": {**MINE, "exposed": "127.0.0.1"}}
        outs = self._sweep([c])
        self.assertNotIn("windowed", outs[0])
        self.assertEqual(c["window_class"], "C")
        c2 = {"kind": "listen_ports", "sev": "high", "detail": "p", "target": {**MINE, "exposed": "127.0.0.1"}}
        self.assertEqual(self._sweep([c2], _win(confirmed="sec"))[0].get("windowed"), "ab12cd34")

    def test_the_guardian_keeps_what_is_windowed_out_of_the_alerts(self):
        slow = guard.SlowLayer.__new__(guard.SlowLayer)
        slow.queue = []
        with mock.patch.object(slow, "_flush_deferred", create=True), \
                mock.patch.object(guard.notify, "channels", return_value=[]):
            slow._done = __import__("queue").Queue()
            slow.feed([{"kind": "listen_ports", "sev": "high"}], [{"new": True, "windowed": "ab12cd34"}])
        self.assertEqual(slow.queue, [])


class Signals(unittest.TestCase):
    def _t(self, wday, hour):
        base = time.mktime((2027, 1, 4, hour, 0, 0, 0, 0, -1))   # a Monday
        return base + wday * 86400

    def test_an_origin_never_seen(self):
        w = {"since": self._t(0, 10)}
        logins = [(self._t(0, 10) - 86400 * k, "198.51.100.20") for k in range(1, 4)]
        self.assertEqual(workwin.signals(w, [], logins, "203.0.113.9"), ["new_origin"])
        self.assertEqual(workwin.signals(w, [], logins, "198.51.100.99"), [])
        self.assertEqual(workwin.signals(w, [], [], "203.0.113.9"), [])          # nothing to compare with

    def test_an_unusual_hour_with_enough_to_compare(self):
        past = [(self._t(0, 10) - 86400 * 7 * k - 3600 * j, None) for k in (1, 2, 3) for j in range(4)]
        self.assertIn("unusual_hour", workwin.signals({"since": self._t(6, 3)}, [], past, None))
        self.assertNotIn("unusual_hour", workwin.signals({"since": self._t(0, 10)}, [], past, None))
        self.assertNotIn("unusual_hour", workwin.signals({"since": self._t(6, 3)}, [], past[:5], None))

    def test_a_place_none_of_its_windows_came_from(self):
        hist = [{"t": self._t(0, 10) - 86400, "net": "198.51.100.0/24"}]
        logins = [(self._t(0, 10) - 86400, "203.0.113.5")]
        self.assertEqual(workwin.signals({"since": self._t(0, 10)}, hist, logins, "203.0.113.9"), ["new_place"])

    def test_the_opening_is_higher_with_signals_until_someone_confirms(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}), \
                mock.patch.object(workwin, "_unix_user", return_value="ana"), \
                mock.patch.object(workwin, "_session_origin", return_value="203.0.113.9"), \
                mock.patch.object(workwin, "_logins", return_value=[(NOW - 86400, "198.51.100.20")]):
            with mock.patch.object(workwin, "windows", return_value=[_win()]):
                f = workwin.findings(NOW)[0]
            self.assertEqual(f["sev"], "high")
            self.assertIn("un origen nunca visto para esa persona", f["detail"])
            with mock.patch.object(workwin, "windows", return_value=[_win(confirmed="sec")]):
                self.assertEqual(workwin.findings(NOW)[0]["sev"], "med")
            self.assertEqual(workwin.load_state()["ab12cd34"]["net"], "203.0.113.0/24")


class TheSummaryAndAccepting(Isolated):
    def _fill(self):
        items = {"fpC1": {"cls": "C", "kind": "listen_ports", "detail": "puerto 631 local", "at": NOW - 900},
                 "fpB1": {"cls": "B", "kind": "suid_new", "detail": "suid nuevo /usr/local/bin/x", "at": NOW - 800},
                 "fpC2": {"cls": "C", "kind": "integrity", "detail": "cambió nginx", "at": NOW - 700},
                 "fpA1": {"cls": "A", "kind": "reverse_shell", "detail": "shell inversa", "at": NOW - 600}}
        workwin._update(lambda d: d.update({"ab12cd34": {**workwin._record(_win()), "items": items}}))

    def test_the_summary_says_which_alerts_were_that_sessions(self):
        from arx.modules.response import findings_store
        self._fill()
        found = {"fpB1": {"sev": "high", "kind": "suid_new", "first_seen": NOW - 800},
                 "fpA1": {"sev": "crit", "kind": "reverse_shell", "first_seen": NOW - 600},
                 "other": {"sev": "high", "kind": "port_scan", "first_seen": NOW - 500}}
        with mock.patch.object(actionlog, "read", return_value=[]), \
                mock.patch.object(findings_store, "load_findings", return_value=found):
            text = workwin.summary(_win(until=NOW - 60, closed_by="session"),
                                   workwin.load_state()["ab12cd34"])
        for want in ("Propuesto como aceptable: 2 (nada se acepta solo)",
                     "Avisado al momento: 1 peligroso(s), 1 tratado(s) como ataque",
                     "2 de esa sesión, 1 no", "sudo arx window review ab12cd34"):
            self.assertIn(want, text)

    def test_review_numbers_the_proposed_first_and_accepting_all_takes_only_them(self):
        self._fill()
        items, witness = workwin.review_list("ab12cd34")
        self.assertEqual([fp for fp, _i in items], ["fpC1", "fpC2", "fpB1"])   # A is never offered here
        out = io.StringIO()
        with redirect_stdout(out):
            workwin._review("ab12cd34")
        self.assertIn(witness, out.getvalue())
        with mock.patch.object(accounts, "authorize", return_value="sec"), \
                mock.patch.object(response, "accept", side_effect=lambda fp, by: f"aceptado {fp}") as acc, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(workwin._accept("ab12cd34", "", "000000000000"), 1)   # the list it saw is not this one
            acc.assert_not_called()
            self.assertEqual(workwin._accept("ab12cd34", "", witness), 0)
        self.assertEqual(sorted(c.args[0] for c in acc.call_args_list), ["fpC1", "fpC2"])
        self.assertEqual([fp for fp, _i in workwin.review_list("ab12cd34")[0]], ["fpB1"])

    def test_one_by_one_needs_the_account(self):
        self._fill()
        with mock.patch.object(accounts, "authorize", return_value=None), \
                mock.patch.object(response, "accept") as acc, redirect_stdout(io.StringIO()):
            self.assertEqual(workwin._accept("ab12cd34", "3", None), 1)
        acc.assert_not_called()
        with mock.patch.object(accounts, "authorize", return_value="sec"), \
                mock.patch.object(response, "accept", return_value="ok") as acc, redirect_stdout(io.StringIO()):
            self.assertEqual(workwin._accept("ab12cd34", "3", None), 0)
            self.assertEqual(workwin._accept("ab12cd34", "9", None), 1)
        self.assertEqual(acc.call_args.args[0], "fpB1")


if __name__ == "__main__":
    unittest.main()

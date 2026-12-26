"""0.1.3 · what is said and what is done: a work window that ends in any way is summed up, accepting is about what was
shown and nothing else, where a person logs in from does not leave the server with `ai.anonymize`, and a button of the
chat or of the console does what it says or says why not."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cuentas_fake import GUARD, _Gate  # noqa: E402

from arx import accounts, config, notify  # noqa: E402
from arx.ai import chat, privacy  # noqa: E402
from arx.console import relay  # noqa: E402
from arx.modules import (actionlog, actions, contain, guard, opwrites, response, revert, selfprotect,  # noqa: E402
                         telegram, users, workwin)

NOW = 1_800_100_000.0
MINE = {"loginuid": 1001, "ses": 7}
HOME = "203.0.113.9"
ANON = {"ai": {"anonymize": True}}


def _win(**kw):
    return {"kind": "work", "id": "ab12cd34", "account": "ana", **MINE, "since": NOW - 3600, "until": NOW + 600,
            "reason": "impresora de recepción", "scope": {}, "closed_by": None, "confirmed": None, **kw}


def _work(fp):
    return {"fp": fp, "kind": "unexpected_exec", "sev": "high", "detail": fp, "target": {**MINE, "uid": 1001}}


class _Windows(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.asked = []
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}),
                  mock.patch.object(workwin, "_unix_user", lambda u: "ana"),
                  mock.patch.object(workwin, "_proc_session", return_value=None),
                  mock.patch.object(workwin, "_session_origin", return_value=None),
                  mock.patch.object(workwin, "_logins", return_value=[]),
                  mock.patch.object(workwin, "_ask", side_effect=lambda r: self.asked.append(r) or {"ok": True}),
                  mock.patch.object(opwrites, "boot_now", return_value=30 * 86400.0),
                  mock.patch.object(actionlog, "read", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        for memory in (workwin._summaries, workwin._met):
            memory.clear()
            self.addCleanup(memory.clear)

    def sweep(self, ws, fs=(), now=NOW):
        fs = list(fs)
        with mock.patch.object(workwin, "windows", return_value=ws):
            told = workwin.findings(now)
            outs = [{"fp": f["fp"], "new": True} for f in fs]
            workwin.classify_sweep(fs, outs, now)
        return told, outs


class AWindowThatEnds(_Windows):
    def test_what_comes_after_it_closed_is_an_alert_like_any_other(self):
        _t, outs = self.sweep([_win()], [_work("dentro")])
        self.assertEqual(outs[0]["windowed"], "ab12cd34")
        for how in ("sec", "contained", "session"):
            closed = _win(until=NOW + 60, closed_by=how)
            told, outs = self.sweep([closed], [_work("fuera")], NOW + 90)
            self.assertNotIn("windowed", outs[0])
            self.assertEqual([t["kind"] for t in told], ["work_window_closed"])
            self.assertIn("Propuesto como aceptable: 1 ", told[0]["detail"])

    def test_one_the_gate_no_longer_has_is_summed_up_as_closed(self):
        self.sweep([_win()], [_work("callado")])
        told, _ = self.sweep([], now=NOW + 30)
        self.assertEqual([t["kind"] for t in told], ["work_window_closed"])
        self.assertIn("se reinició", told[0]["detail"])
        self.assertIn("Propuesto como aceptable: 1 ", told[0]["detail"])
        again, _ = self.sweep([], now=NOW + 60)
        self.assertEqual(again, told)                                 # the same words: it is alerted once
        self.assertEqual(self.sweep([], now=NOW + 2 * 86400)[0], [])

    def test_also_days_later(self):
        self.sweep([_win()], [_work("callado")])
        told, _ = self.sweep([], now=NOW + 5 * 86400)                 # the server was off
        self.assertEqual([t["kind"] for t in told], ["work_window_closed"])

    def test_a_gate_that_does_not_answer_closes_nothing_until_its_time_is_well_past(self):
        self.sweep([_win()], [_work("callado")])
        self.assertEqual(self.sweep(None, now=NOW + 30)[0], [])
        told, outs = self.sweep(None, [_work("otro")], NOW + 600 + workwin.SILENT_S + 1)
        self.assertEqual([t["kind"] for t in told], ["work_window_closed"])
        self.assertNotIn("windowed", outs[0])

    def test_a_guardian_that_starts_closes_the_ones_of_before(self):
        self.sweep([_win()], [_work("callado")])
        workwin._met.clear()                                          # another process
        told, outs = self.sweep([_win()], now=NOW + 30)
        self.assertEqual(self.asked, [{"op": "work_close", "id": "ab12cd34", "by": workwin.RESTARTED}])
        self.assertEqual([t["kind"] for t in told], ["work_window_closed"])
        self.assertIn("se reinició", told[0]["detail"])
        workwin._met.clear()
        told, _ = self.sweep([_win(id="ffff0000")], now=NOW + 60)     # opened while no guardian was running: it stays
        self.assertIn("work_window_opened", [t["kind"] for t in told])

    def test_after_the_server_started_again_its_session_number_is_somebody_elses(self):
        self.sweep([_win()])
        with mock.patch.object(opwrites, "boot_now", return_value=100.0):
            w = workwin._lost("ab12cd34", workwin.load_state()["ab12cd34"], NOW + 500, False)
        self.assertEqual(w["until"], NOW + 400)

    def test_with_its_summary_said_the_rest_is_an_alert(self):
        self.sweep([_win()], [_work("uno")])
        workwin._update(lambda d: d["ab12cd34"].update(summed_at=NOW, summary="x"))
        _t, outs = self.sweep([_win()], [_work("dos")], NOW + 5)
        self.assertNotIn("windowed", outs[0])

    def test_what_could_not_be_written_down_is_not_kept_quiet(self):
        self.sweep([_win()])
        with mock.patch.object(workwin, "_update", side_effect=OSError("full")), self.assertRaises(OSError):
            fs, outs = [_work("x")], [{"fp": "x", "new": True}]
            with mock.patch.object(workwin, "windows", return_value=[_win()]):
                workwin.classify_sweep(fs, outs, NOW)
        self.assertNotIn("windowed", outs[0])
        with mock.patch.object(workwin, "_update", side_effect=OSError("full")):
            told, _ = self.sweep([_win(until=NOW + 5, closed_by="session")], now=NOW + 10)
        self.assertEqual([t["kind"] for t in told], ["work_window_closed"])

    def test_past_its_list_the_rest_is_said(self):
        with mock.patch.object(workwin, "ITEMS_MAX", 2):
            _t, outs = self.sweep([_win()], [_work(f"f{i}") for i in range(4)])
            self.assertEqual([bool(o.get("windowed")) for o in outs], [True, True, False, False])
            _t, outs = self.sweep([_win()], [_work(f"f{i}") for i in range(4)], NOW + 30)
            self.assertEqual([bool(o.get("windowed")) for o in outs], [True, True, False, False])
            told, _ = self.sweep([_win(until=NOW + 40, closed_by="session")], now=NOW + 60)
        self.assertIn("más de los 2", told[0]["detail"])

    def test_they_are_said_while_arx_learns(self):
        for kind in ("work_window_opened", "work_window_closed", "account_suspicious"):
            self.assertTrue(guard.learning_keeps({"kind": kind, "sev": "med"}), kind)

    def test_the_gate_never_drops_an_open_one_to_make_room(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        t = time.time()
        live = {"kind": "work", "id": "live", "account": "luis", "until": t + 900, "loginuid": 5, "ses": 5}
        k.windows = [live] + [{"kind": "work", "id": str(i), "account": "x", "until": t - 5, "closed_by": "session"}
                              for i in range(selfprotect.WORK_WINDOWS_KEPT)]
        spec = {"reason": "impresora de recepción", "seconds": 600, "scope": {}}
        op = accounts._slug(workwin.grant_action(workwin.check_request(spec)))
        with mock.patch.object(k, "_grant", return_value={"full": True, "perm": "window", "op": op, "account": "ana"}), \
                mock.patch.object(selfprotect, "_session_of", return_value=(1001, 7)), \
                mock.patch.object(selfprotect, "_session_anchor", return_value={}), \
                mock.patch.object(k, "_event"), mock.patch.object(opwrites, "boot_now", return_value=100.0):
            self.assertTrue(k._work_open(spec, 100)["ok"])
        self.assertIn(live, k.windows)
        self.assertEqual(len(k.windows), selfprotect.WORK_WINDOWS_KEPT)


class AcceptingWhatWasShown(_Windows):
    def _fill(self, n=45):
        items = {f"fp{i:02}": {"cls": "C", "kind": "executables", "sev": "high", "at": NOW + i} for i in range(n)}
        workwin._update(lambda d: d.update({"ab12cd34": {**workwin._record(_win(until=time.time())), "items": items}}))

    def test_a_page_says_what_it_leaves_out_and_accepts_only_itself(self):
        self._fill()
        t = workwin.chat_review("ab12cd34")
        self.assertIn("  30. ", t)
        self.assertNotIn("  31. ", t)
        self.assertIn("30 de 45", t)
        under = actions.after({"action": "window_list", "ref": "ab12cd34"})
        self.assertEqual([o["action"] for o in under], ["window_accept", "window_list"])
        self.assertIn("  45. ", workwin.chat_review(under[1]["ref"]))
        second = actions.after(under[1])
        self.assertEqual([o["action"] for o in second], ["window_accept"])
        with mock.patch.object(response, "accept", return_value="ok") as acc:
            wid, _, seen = under[0]["ref"].partition(":")
            self.assertTrue(workwin.accept_all(wid, seen, "sec")[0])
            self.assertEqual([c.args[0] for c in acc.call_args_list], [f"fp{i:02}" for i in range(30)])
            self.assertFalse(workwin.accept_all(wid, workwin.review_list(wid)[1] + "x", "sec")[0])
            wid, _, seen = second[0]["ref"].partition(":")            # the other page is still what was seen
            self.assertTrue(workwin.accept_all(wid, seen, "sec")[0])
        self.assertEqual(acc.call_count, 45)
        self.assertIn("No queda nada", workwin.chat_review("ab12cd34"))

    def test_the_buttons_come_under_the_list_in_the_chat(self):
        self._fill(2)
        cfg = {"notify": {"telegram_chat_id": "1"}}
        token = actions.issue({"action": "window_list", "ref": "ab12cd34"})
        sent = []
        with mock.patch.object(telegram, "_may", return_value=None), \
                mock.patch.object(telegram, "enabled", return_value=True), mock.patch.object(response, "record"), \
                mock.patch.object(telegram, "_api", side_effect=lambda c, m, p, post=None: sent.append((m, p)) or {}):
            telegram._on_button_as(cfg, {"id": "q", "data": "a:" + token}, {"message_id": 5}, "1", None, None)
        body = [p for m, p in sent if m == "sendMessage"][0]
        self.assertIn("2 por revisar", body["text"].replace("para revisar", "por revisar"))
        self.assertEqual(len(body["reply_markup"]["inline_keyboard"][0]), 1)


class ClosingAWindow(unittest.TestCase):
    WS = [{"id": "ab12cd34", "account": "ana"}]

    def close(self, account, perms, ws=None):
        asked = []
        with mock.patch.object(workwin, "_ask", side_effect=lambda r: asked.append(r["op"]) or (
                {"windows": self.WS if ws is None else ws} if r["op"] == "work_list" else {"ok": True})):
            ok, msg = workwin.chat_close("ab12cd34", account, f"telegram:{account}",
                                         lambda p: None if p in perms else "sin permiso")
        return ok, msg, "work_close" in asked

    def test_ones_own_or_with_decide(self):
        self.assertEqual(self.close("ana", {"window"})[::2], (True, True))
        self.assertEqual(self.close("sec", {"decide"})[::2], (True, True))
        self.assertEqual(self.close("beto", {"window"})[::2], (False, False))
        self.assertEqual(self.close(None, {"window"})[::2], (False, False))
        self.assertEqual(self.close("beto", {"read"}), (False, "sin permiso", False))
        self.assertEqual(self.close("ana", {"window"}, ws=[])[::2], (False, False))

    def test_the_button_looks_at_the_account_that_pressed_it(self):
        doc = {"accounts": {"beto": {"role": "operator", "status": "active"},
                            "sec": {"role": "subadmin", "perms": ["decide"], "status": "active"}}}
        with mock.patch.object(accounts, "exist", return_value=True), mock.patch.object(accounts, "load", return_value=doc):
            self.assertIsNone(workwin.may_of("telegram:sec")("decide"))
            self.assertIsNotNone(workwin.may_of("telegram:beto")("decide"))
            self.assertIsNone(workwin.may_of("telegram:beto")("window"))
            self.assertIsNotNone(workwin.may_of("telegram")("window"))


class ConfirmingAWindow(unittest.TestCase):
    def test_a_full_pass_for_that_window(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.windows = [_win()]
        good = {"account": "sec", "perm": "decide", "full": True,
                "op": accounts._slug(workwin.confirm_action("ab12cd34"))}
        with mock.patch.object(k, "_event"):
            for bad in ({"full": False}, {"perm": "window"}, {"op": accounts._slug(workwin.confirm_action("ffff0000"))}):
                with mock.patch.object(k, "_grant", return_value={**good, **bad}):
                    self.assertFalse(k._work_confirm({"id": "ab12cd34"}, 1)["ok"], bad)
            self.assertIsNone(k.windows[0]["confirmed"])
            with mock.patch.object(k, "_grant", return_value=good):
                self.assertTrue(k._work_confirm({"id": "ab12cd34"}, 1)["ok"])


class AcceptingASignal(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def acc(*signals):
        return {"name": "bob", "uid": 1001, "level": 3, "signals": list(signals)}

    def test_it_is_about_that_network_that_key_and_that_group(self):
        pairs = ((("new_origin", {"origin": "198.51.100.7"}), ("new_origin", {"origin": "203.0.113.66"})),
                 (("key_after_seal", {"fingerprint": "SHA256:a", "file": "/f"}),
                  ("key_after_seal", {"fingerprint": "SHA256:b", "file": "/f"})),
                 (("group_new", {"group": "docker"}), ("group_new", {"group": "sudo"})),
                 (("keys_recent", {"file": "/f", "changed": 1}), ("keys_recent", {"file": "/f", "changed": 2})))
        for (code, one), (_c, other) in pairs:
            a = self.acc(users._sig(code, "t", **one))
            e = {}
            facts = users._signals_to_say(a, e)
            self.assertEqual(len(facts), 1)
            config.write_json(users._known_path(), {"accounts": {"bob": {"uid": 1001, **e}}})
            with mock.patch.object(response, "record"):
                self.assertTrue(users.accept_signals("bob", facts, "telegram:sec")[0])
            e = users.load_known()["accounts"]["bob"]
            self.assertIsNone(users._signals_to_say(a, e), code)
            self.assertEqual(len(users._signals_to_say(self.acc(users._sig(code, "t", **other)), e)), 1, code)

    def test_another_address_of_the_same_network_is_the_same_fact(self):
        one, two = (users.signal_fact(users._sig("new_origin", "t", origin=o)) for o in ("198.51.100.7", "198.51.100.99"))
        self.assertEqual(one, two)

    def test_a_second_one_with_the_first_still_there_is_said(self):
        e, first = {}, users._sig("group_new", "t", group="docker")
        self.assertTrue(users._signals_to_say(self.acc(first), e))
        self.assertTrue(users._signals_to_say(self.acc(first, users._sig("group_new", "t", group="sudo")), e))

    def test_the_button_accepts_only_the_signals_the_alert_shows(self):
        a = self.acc(*(users._sig("key_after_seal", f"llave {i}", fingerprint=f"SHA256:{i}") for i in range(7)))
        f = users._suspicious_finding(a, users._signals_to_say(a, {}))
        self.assertEqual(f["detail"].count("llave "), users.SHOWN_MAX)
        self.assertIn("y 3 más", f["detail"])
        ref = next(o["ref"] for o in actions.offers(f, {"fp": "f1"}) if o["action"] == "legit")
        self.assertEqual(len(ref.partition(":")[2].split(",")), users.SHOWN_MAX)
        self.assertLessEqual(len(ref), 200)                           # a request keeps 200 characters of it
        for fact in ref.partition(":")[2].split(","):
            self.assertRegex(fact, users.FACT_RE)


class WhereAPersonLogsInFrom(unittest.TestCase):
    def setUp(self):
        privacy._seen.clear()
        self.addCleanup(privacy._seen.clear)
        for p in (mock.patch.object(privacy, "_origins", mock.Mock(get=lambda *a: {HOME, "2001:db8::7", "casa.example.net"})),
                  mock.patch.object(privacy, "_recent", mock.Mock(get=lambda *a: set())),
                  mock.patch.object(privacy, "_country", return_value="")):
            p.start()
            self.addCleanup(p.stop)

    def test_to_the_model_in_any_text_and_an_attackers_as_it_is(self):
        an = privacy.Anonymizer(True)
        out = an.text(f"login from {HOME}. y ::ffff:{HOME}, 2001:db8::7: ok, casa.example.net; scan 198.51.100.77")
        for x in (HOME, "2001:db8::7", "casa.example.net"):
            self.assertNotIn(x, out)
        self.assertIn("198.51.100.77", out)
        self.assertEqual(an.restore("net-1"), HOME)
        self.assertEqual(an.text("a las 10:30:00, std::string, ::1"), "a las 10:30:00, std::string, ::1")

    def test_one_that_has_just_logged_in(self):
        self.assertIn("198.51.100.77", privacy.for_channel("ana@198.51.100.77", ANON))
        privacy.note_login("ana@198.51.100.77")
        self.assertNotIn("198.51.100.77", privacy.for_channel("ana@198.51.100.77", ANON))

    def test_to_the_channels(self):
        text = f"acceso de ana desde {HOME}"
        self.assertEqual(privacy.for_channel(text, {}), text)
        self.assertEqual(privacy.for_channel(text, ANON), "acceso de ana desde ‹dirección›")
        sent = []
        with mock.patch.object(notify, "bot_token", return_value="t"):
            notify.send(text, {**ANON, "notify": {"webhook_url": "https://x.example", "telegram_chat_id": "1"}},
                        post=lambda url, body: sent.append(body) or {})
        telegram._reply({**ANON}, "1", text, post=lambda url, body, timeout=0: sent.append(body) or {})
        self.assertGreaterEqual(len(sent), 2)
        self.assertNotIn(HOME, json.dumps(sent))
        self.assertNotIn(HOME, relay._said(text, cfg=ANON))
        with mock.patch.object(relay, "_one", return_value={"ok": True, "msg": text}), \
                mock.patch.object(relay, "_remember"), mock.patch.object(relay, "_load", return_value={}):
            r = relay.handle("https://c.example", [{"id": "0" * 16, "action": "undo", "ref": "x"}], ANON)
        self.assertNotIn(HOME, r[0]["msg"])

    def test_every_origin_of_the_account_in_its_dossier(self):
        many = [f"198.51.100.{i}" for i in range(100, 130)]
        ctx = {"logins": {"bob": [{"t": NOW + i, "origin": ip} for i, ip in enumerate(many)]}}
        sent = []

        class Eng:
            last = {}

            def providers_in_order(self):
                return ["p"]

            def ask_json(self, m, *a, **k):
                sent.append(m[0]["content"])
                return {}, "p", "ok"
        with mock.patch.object(users, "dossier", return_value=mock.Mock(by_id={}, facts=[])), \
                mock.patch("arx.ai.dossier.render", return_value="\n".join(many)):
            users._explain_ai({"name": "bob", "logins": {"origins": many[:20], "last_origin": many[-1]}}, ctx, ANON, Eng())
        self.assertEqual([ip for ip in many if ip in sent[0]], [])

    def test_the_chat_and_the_analysis_of_the_guardian(self):
        asked = []

        class Eng:
            def providers_in_order(self):
                return ["p"]

            def ask_json(self, m, *a, **k):
                asked.append(json.dumps(m))
                return ({"next": "tool", "tool": "logins", "args": {"ip": "net-1"}} if len(asked) == 1 else
                        {"next": "final", "answer": "entró desde net-1"}), "p", "ok"
        from arx.ai import dossier
        d = dossier.Dossier()
        d.add("open_findings", [f"high ana@{HOME}"], dossier.ATTACKER)
        with mock.patch.object(chat, "state_facts", return_value=d), \
                mock.patch.object(chat.tools, "run", return_value=[("logins", [f"ana@{HOME}"], "daemon")]) as run:
            out = chat.answer(f"¿quién entró desde {HOME}?", ANON, eng=Eng(),
                              history=[{"role": "assistant", "content": f"vi {HOME}"}])
        self.assertEqual(run.call_args[0][1], {"ip": HOME})
        self.assertNotIn(HOME, "".join(asked))
        self.assertEqual(out, f"entró desde {HOME}")                  # on the server, the address itself
        with mock.patch.object(guard, "build_dossier", return_value={"new_findings": [{"detail": f"ana@{HOME}"}]}):
            self.assertNotIn(HOME, guard._request_for_model([], {}, "?", None, guard._anonymizer(ANON)))


class ContainingFromAChannel(unittest.TestCase):
    PLAN = {"user": "bob", "uid": 1002, "items": [{"id": "lock", "kind": "lock", "text": "x", "available": True,
                                                    "default": True, "danger": None}]}

    def _do(self, bound=False, done=True, not_mine=False, pl=None):
        me = {"user": None, "loginuid": None, "ip": None, "loginuids": [], "bound": bound}
        with mock.patch.object(contain, "chat_requester", return_value=me), \
                mock.patch.object(contain, "plan", return_value=pl or self.PLAN), \
                mock.patch.object(contain, "apply", return_value={"done": [{"id": "lock", "ok": done}]}) as ap, \
                mock.patch.object(contain, "_chat_lines", return_value=["x"]), \
                mock.patch.object(relay, "_check_code", return_value=None), mock.patch.object(relay, "_tell"), \
                mock.patch.object(relay, "_by", return_value="console:sec"), \
                mock.patch.object(config, "load_config", return_value={}):
            r = relay._one("u", {"action": "contain", "ref": "bob", "code": "123456",
                                 **({"not_mine": True} if not_mine else {})}, True, {})
        return r, ap.called

    def test_it_says_ok_only_if_it_was_done(self):
        r, applied = self._do()
        self.assertEqual((r["ok"], applied), (False, False))
        self.assertIn("no es mía", r["msg"])
        r, applied = self._do(not_mine=True)
        self.assertEqual((r["ok"], applied), (True, True))
        self.assertTrue(self._do(bound=True)[0]["ok"])
        r, _a = self._do(bound=True, done=False)
        self.assertFalse(r["ok"])
        self.assertIn("NO se contuvo", r["msg"])
        r, applied = self._do(bound=True, pl={**self.PLAN, "items": []})
        self.assertEqual((r["ok"], applied), (False, False))

    def test_the_console_hands_over_who_asked_and_what_they_ticked(self):
        from arx.modules import witness_server
        w = witness_server.Witness.__new__(witness_server.Witness)
        a = {"console_queue": [{"id": "1", "action": "contain", "ref": "bob", "code": "123456", "t": NOW, "person": "sec",
                                "not_mine": True}, {"id": "2", "action": "undo", "ref": "x", "code": "", "t": NOW}]}
        out = w._console_out(a, NOW)
        self.assertEqual((out[0]["person"], out[0]["not_mine"]), ("sec", True))
        self.assertEqual(set(out[1]), {"id", "action", "ref", "code"})


class TheSecondApproval(unittest.TestCase):
    def test_the_first_one_still_has_to_decide_when_it_is_done(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        doc = {"accounts": {"sec": {"role": "subadmin", "perms": ["decide"], "status": "active"}}}
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}), mock.patch.object(accounts, "exist", return_value=True), \
                mock.patch.object(accounts, "load", return_value=doc), \
                mock.patch.object(revert, "plan", return_value={"user": "bob"}), \
                mock.patch.object(revert, "_chat_todo", return_value=[{"id": "k1"}]), \
                mock.patch.object(revert, "_needs_second", return_value=True), \
                mock.patch.object(revert, "fingerprint", return_value="fp"), \
                mock.patch.object(revert, "_chat_done", return_value=[]), \
                mock.patch.object(revert, "apply", return_value={"done": [{"ok": True}]}) as ap:
            for perms, done in (([], False), (["decide"], True)):
                doc["accounts"]["sec"]["perms"] = ["decide"]
                revert.chat_apply("bob", "fp", "telegram:sec", {})
                aid = next(iter(config.read_json(revert._approvals_path(), {})))
                doc["accounts"]["sec"]["perms"] = perms
                self.assertEqual(revert.chat_approve(aid, "telegram:otra", {})[0], done)
                self.assertEqual(ap.called, done)


class KeepingTheLogLonger(_Gate):
    """The whole way: the button, the code, the configuration and the gate that vouches for it."""

    def setUp(self):
        super().setUp()
        ok, code = accounts.invite("mperez", "sec", "sec", "subadmin", ["read", "operate", "decide", "configure"])
        self.assertTrue(ok, code)
        ok, why, self.secrets["sec"], _seed = accounts.enroll("sec", code, "una frase larga para seguridad")
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code("sec", self.code("sec")))
        self.assertTrue(accounts.bind_channel("telegram", "sec")[0])
        self.start()
        accounts._forget_gate()
        self.pid = GUARD
        p = mock.patch.object(response, "record", lambda e: self.records.append(e.get("kind")))
        p.start()
        self.addCleanup(p.stop)

    def press(self, days):
        token = actions.issue({"action": "keep_longer", "ref": str(days)}, self.now)
        self.assertIsNone(telegram._may(actions.perm_for(actions.peek(token, self.now))))
        return telegram._confirm_with_code(token, self.code("sec"), self.now)

    def kept(self):
        return tuple((d.get("actions") or {}).get("retention_days")
                     for d in (config.load_config_disk(), self.k.files["config"]))

    def test_the_button_does_it_and_the_gate_takes_it(self):
        self.assertIn("✓", self.press(120))
        self.assertEqual(self.kept(), (120, 120))

    def test_never_shorter_than_it_is(self):
        self.press(120)
        self.assertIn("no se cambió nada", self.press(100))
        self.assertEqual(self.kept(), (120, 120))

    def test_without_that_pass_the_guardian_changes_nothing_and_says_so(self):
        from arx.modules import config_cli
        for action in ("", actionlog.keep_action(150)):                # none, or the one of another value
            self.assertIsNone(accounts.channel_check("telegram", "configure", self.code("sec"), action=action)[0])
            ok, msg = config_cli.change(actionlog.RETENTION_KEY, "365", by="x", word_ok=lambda: True)
            self.assertFalse(ok, msg)
            self.assertEqual(self.kept(), (None, None))


if __name__ == "__main__":
    unittest.main()

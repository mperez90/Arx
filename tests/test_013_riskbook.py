"""The book of steps of 90 days (riskbook.py): what counts as a story, what does not, its size, its seal and how it is
made again from the incident log."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _intrusion_base as ib  # noqa: E402

from arx.modules import intrusion, response, riskbook  # noqa: E402

T0 = datetime(2026, 9, 1, 12, tzinfo=timezone.utc)
DAY = 86400


def step(subject, day, cls, sev=2, n=0, refs=None, kind="integrity"):
    return {"subject": subject, "at": (T0 + timedelta(days=day)).isoformat(), "cls": cls, "kind": kind, "sev": sev,
            "fp": riskbook.digest(f"{subject}|{day}|{cls}|{n}"), **({"refs": refs} if refs else {})}


class Book(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(intrusion, "privilege", lambda u: "admin" if u == "alice" else "user")
        p.start()
        self.addCleanup(p.stop)
        riskbook.reset()
        self.addCleanup(riskbook.reset)

    def put(self, *steps, day=None):
        for s in steps:
            riskbook.add([s], datetime.fromisoformat(s["at"]))

    def at(self, day):
        return T0 + timedelta(days=day)

    def story(self, name, day, level=1):
        return riskbook.story_of(name, level, self.at(day))


class Story(Book):
    def test_three_classes_on_different_days_with_a_serious_one(self):
        self.put(step("user:bob", 0, "access"), step("user:bob", 30, "exec"))
        self.assertIsNone(self.story("bob", 30))
        self.put(step("user:bob", 60, "privesc", 3))
        s = self.story("bob", 60)
        self.assertEqual(s["classes"], ["access", "exec", "privesc"])
        self.assertIn("2026-09-01", riskbook.told(s))

    def test_the_same_class_again_is_not_a_story(self):
        self.put(*(step("user:bob", d, "exec", 4) for d in range(0, 60, 3)))
        self.assertIsNone(self.story("bob", 60))

    def test_all_in_one_day_belongs_to_the_other_chain(self):
        self.put(step("user:bob", 0, "access"), step("user:bob", 0.2, "exec", 3), step("user:bob", 0.5, "privesc", 4))
        self.assertIsNone(self.story("bob", 1))

    def test_without_a_serious_one_there_is_none(self):
        self.put(step("user:bob", 0, "access", 4), step("user:bob", 9, "exec"), step("user:bob", 20, "discovery"))
        self.assertIsNone(self.story("bob", 20))

    def test_powerful_account_needs_two(self):
        self.put(step("user:carol", 0, "access"), step("user:carol", 5, "exec", 3))
        self.assertIsNone(self.story("carol", 5, level=1))
        self.assertIsNotNone(self.story("carol", 5, level=3))

    def test_the_daily_work_of_an_administrator(self):
        self.put(step("user:alice", 0, "access", 3), step("user:alice", 4, "persist", 4), step("user:alice", 8, "discovery", 3),
                 step("user:alice", 12, "evasion", 3))
        self.assertIsNone(self.story("alice", 12, level=4))

    def test_a_step_is_over_after_90_days(self):
        self.put(step("user:bob", 0, "access"), step("user:bob", 30, "exec"), step("user:bob", 60, "privesc", 3))
        self.assertIsNotNone(self.story("bob", 89))
        riskbook.findings(self.at(80))
        self.assertIsNone(self.story("bob", 91))

    def test_accounts_and_sudo_rules_are_the_work_of_an_administrator(self):
        away, back = [f"s{riskbook.digest('b|7')}"], [f"s{riskbook.digest('b|9')}"]
        self.put(step("user:alice", 0, "access", 3, refs=away), step("user:alice", 10, "privesc", 4, refs=back),
                 step("user:alice", 20, "privesc", 3), step("user:alice", 30, "persist", 4))
        self.assertIsNone(self.story("alice", 30, level=4))
        self.put(step("user:alice", 40, "exec", 3))   # and its class still counts in a story with a serious step
        self.assertEqual(self.story("alice", 40, level=4)["classes"], ["access", "exec", "persist", "privesc"])
        self.put(step("user:bob", 0, "access", 3), step("user:bob", 10, "privesc", 4), step("user:bob", 20, "persist"))
        self.assertIsNotNone(self.story("bob", 20))   # who does not administer has no such work

    def test_an_access_is_new_only_the_first_time(self):
        first, later = [f"s{riskbook.digest('b|7')}"], [f"s{riskbook.digest('b|9')}"]
        for name, a, b in (("alice", first, later), ("carol", None, None), ("erin", None, later)):   # with its session known or not
            with self.subTest(name):
                self.put({**step(f"user:{name}", 0, "access", 3, refs=a), "fp": "aa11aa11"},
                         {**step(f"user:{name}", 10, "access", 3, refs=b), "fp": "aa11aa11"},
                         step(f"user:{name}", 10.02, "privesc", 4, refs=b))
                self.assertIsNone(self.story(name, 10.02, level=4))
        # read in the other order, it is still the session of the first time that counts
        self.put({**step("user:dave", 10, "access", 3, refs=later), "fp": "aa11aa12"},
                 {**step("user:dave", 0, "access", 3, refs=first), "fp": "aa11aa12"},
                 step("user:dave", 2, "privesc", 4, refs=first))
        self.assertIsNotNone(self.story("dave", 2, level=4))

    def test_unless_it_was_done_in_the_session_of_a_new_access(self):
        ref = [f"s{riskbook.digest('b|7')}"]
        self.put(step("user:alice", 0, "access", 3, refs=ref), step("user:alice", 2, "privesc", 4, refs=ref))
        self.assertIsNotNone(self.story("alice", 2, level=4))
        riskbook.forget_subject("user:alice", now=self.at(3))
        self.put(step("user:alice", 4, "access", 3, 1), step("user:alice", 4.02, "privesc", 4, 1, refs=ref),
                 step("user:alice", 8, "persist", 4, 1))   # the session of the access is not known: right after it
        self.assertIsNotNone(self.story("alice", 8, level=4))

    def test_a_service(self):
        self.put(step("unit:web.service", 0, "exec", 3), step("unit:web.service", 10, "discovery"))
        self.assertEqual(riskbook.findings(self.at(10)), [])
        self.put(step("unit:web.service", 20, "c2", 3))
        f, = riskbook.findings(self.at(20))
        self.assertEqual((f["kind"], f["sev"], f["target"]["unit"]), ("slow_story", "high", "web.service"))
        again, = riskbook.findings(self.at(21))
        self.assertEqual(again["fp_key"], f["fp_key"])
        self.assertTrue(riskbook.accept_story(f["item"]))
        self.assertEqual(riskbook.findings(self.at(21)), [])
        self.put(step("unit:web.service", 22, "impact", 3))
        self.assertEqual(riskbook.findings(self.at(22)), [])


class Nets(Book):
    def finding(self, ip, kind="auth_bruteforce", user="?"):
        return {"kind": kind, "sev": "high", "target": {"ip": ip, "user": user}, "fp_key": f"{kind}|{ip}"}

    def nets(self, day, *finds):
        riskbook.add([], self.at(day), [(f, response.fingerprint(f)) for f in finds])

    def test_a_network_alone_says_nothing(self):
        self.nets(0, self.finding("192.0.2.4"))
        self.nets(20, self.finding("192.0.2.9", "port_scan"), self.finding("192.0.2.10", "web_scan"))
        self.assertEqual(riskbook.findings(self.at(20)), [])

    def test_it_adds_only_when_something_ties_it(self):
        refs = [riskbook.digest("192.0.2.50"), "192.0.2.0/24"]
        self.nets(0, self.finding("192.0.2.4", user="carlos"))          # another address, another account, another day
        self.put(step("user:bob", 10, "access", refs=refs), step("user:bob", 20, "exec", 3))
        self.assertIsNone(self.story("bob", 20))
        self.nets(21, self.finding("192.0.2.77", user="bob"))           # that very account was tried from there
        self.assertEqual(self.story("bob", 21)["classes"], ["access", "cred", "exec"])

    def test_the_usual_network_is_not_written(self):
        with mock.patch("arx.modules.sensors._baseline_logins", lambda: {"bob@198.51.100.7"}):
            self.nets(0, self.finding("198.51.100.99"))
        self.assertEqual(riskbook._mem["book"]["subjects"], {})

    def test_a_client_with_an_old_password_is_not_a_step(self):
        f = {"kind": "auth_bruteforce", "sev": "med", "fp": "ab12", "target": {"ip": "203.0.113.9", "user": "?",
                                                                              "service": "mysql", "client": True}}
        d = {"subjects": {}}
        self.assertFalse(riskbook._put_net(d, f, 1000, "ab12", frozenset()))
        self.assertEqual(intrusion.actor_of({**f, "kind": "credential_guessed"})[0], None)

    def test_net_of(self):
        self.assertEqual(riskbook.net_of("::ffff:192.0.2.4"), "192.0.2.0/24")
        self.assertEqual(riskbook.net_of("2001:db8:1:2::3"), "2001:db8:1::/48")
        for x in ("127.0.0.1", "", "nope", "::1", None):
            self.assertIsNone(riskbook.net_of(x))


class Person(Book):
    def test_what_a_person_accepts_is_taken_out_and_does_not_come_back(self):
        steps = [step("user:bob", 0, "access"), step("user:bob", 30, "exec"), step("user:bob", 60, "privesc", 3)]
        self.put(*steps)
        self.assertEqual(riskbook.forget(steps[2]["fp"], now=self.at(61)), ["user:bob"])
        self.assertIsNone(self.story("bob", 61))
        self.put(steps[2])
        self.assertIsNone(self.story("bob", 61))

    def test_unlocking_the_account_clears_its_story(self):
        self.put(step("user:bob", 0, "access"), step("user:bob", 30, "exec"), step("user:bob", 60, "privesc", 3))
        intrusion.human_cleared("bob", self.at(61))
        self.assertIsNone(self.story("bob", 61))


class Size(Book):
    def test_many_small_steps_do_not_push_out_the_serious_one(self):
        self.put(step("user:bob", 0, "exec", 4))
        self.put(*(step("user:bob", 1 + i / 20, "exec", 2, i) for i in range(400)))
        steps = riskbook._mem["book"]["subjects"]["user:bob"]
        self.assertLessEqual(len(steps), riskbook.CLASS_MAX)
        self.assertEqual(max(s["s"] for s in steps), 4)

    def test_networks_never_push_out_an_account(self):
        self.put(step("user:bob", 0, "access"))
        finds = [{"kind": "port_scan", "sev": "high", "target": {"ip": f"10.{i // 250}.{i % 250}.1"}} for i in range(600)]
        riskbook.add([], self.at(1), [(f, riskbook.digest(f["target"]["ip"])) for f in finds])
        subjects = riskbook._mem["book"]["subjects"]
        self.assertIn("user:bob", subjects)
        self.assertEqual(sum(s.startswith("net:") for s in subjects), riskbook.SUBJECTS_MAX["net"])

    def test_the_whole_book_is_small(self):
        with mock.patch.object(response, "record", lambda e: None):
            many = [step(f"{t}:s{i}", 0.01 * k + d, c, 3, k) for t in ("user", "unit") for i in range(150)
                    for d in (0, 1, 2) for k, c in enumerate(sorted(riskbook.CLASSES))]
            t0 = time.process_time()
            riskbook.add(many, self.at(3))
            self.assertLess(time.process_time() - t0, 5)
        self.assertLess(os.path.getsize(os.path.join(self.d, "riskbook.json")), 1_500_000)

    def test_with_nothing_new_nothing_is_opened_or_written(self):
        self.put(step("user:bob", 0, "access"))
        riskbook.findings(self.at(0))
        with mock.patch("builtins.open", side_effect=AssertionError("opened")), \
                mock.patch("arx.config.write_json", side_effect=AssertionError("written")):
            for _ in range(5):
                riskbook.findings(self.at(0))
                riskbook.add([], self.at(0))
                self.assertIsNone(self.story("bob", 0))

    def test_what_does_not_look_like_a_step_is_not_kept(self):
        riskbook.add([{**step("user:bob", 0, "exec"), **bad} for bad in (
            {"subject": "user:a b"}, {"subject": "bob"}, {"cls": "ai"}, {"kind": "Free text"}, {"fp": "zz"}, {"sev": 9})],
            self.at(0))
        self.assertEqual(riskbook._mem["book"]["subjects"], {})


    def test_many_signals_of_one_day_are_not_one_new_step_per_sweep(self):
        self.put(step("user:bob", 0, "exec", 2), *(step("user:bob", 6, "exec", 4, n) for n in (1, 2)))
        many = [step("user:bob", 3 + i / 1000, "exec", 4, 10 + i) for i in range(60)]
        said = []
        with mock.patch.object(response, "record", said.append):
            for start in range(3):
                for sweep in range(20):
                    riskbook.add(many, self.at(6) + timedelta(seconds=30 * sweep))
                riskbook.reset()           # the service starts again: what it had seen is not new either
        self.assertLessEqual(len(said), riskbook.DAY_MAX)

    def test_with_every_class_full_only_what_weighs_more_comes_in(self):
        classes = sorted(riskbook.CLASSES)
        said = []
        with mock.patch.object(response, "record", said.append):
            for day in range(1, 5):
                riskbook.add([step("user:bob", day, c, 3, day) for c in classes], self.at(day))
            before = len(said)
            old = [step("user:bob", day, c, 3, day) for day in range(1, 5) for c in classes]
            for sweep in range(10):
                riskbook.add(old, self.at(4) + timedelta(seconds=30 * sweep))
            self.assertEqual(len(said), before)
            riskbook.add([step("user:bob", 5, classes[0], 3, 77)], self.at(5))
            self.assertEqual(len(said), before + 1)

    def test_what_did_not_fit_is_not_a_new_step_at_every_sweep(self):
        self.put(*(step("user:bob", i, "exec", 3) for i in range(1, 6)))
        said = []
        with mock.patch.object(response, "record", said.append):
            old = step("user:bob", 2, "exec", 2, 9)
            for sweep in range(3):
                riskbook.add([old], self.at(5) + timedelta(minutes=11 * sweep))
            self.assertEqual(said, [])
            riskbook.add([{**old, "sev": 4}], self.at(5.1))   # but it is, when it comes back more serious
            self.assertEqual(len(said), 1)
        self.assertEqual(max(s["s"] for s in riskbook._mem["book"]["subjects"]["user:bob"]), 4)


class Date(Book):
    """A date that jumps does not make the book forget."""
    def setUp(self):
        super().setUp()
        self.seen = 0.0
        for name, fn in (("mark", lambda offset=0.0: {"e": "x", "o": self.seen + offset}),
                         ("elapsed", lambda m: self.seen - m["o"] if m else None)):
            p = mock.patch.object(riskbook.obstime, name, fn)
            p.start()
            self.addCleanup(p.stop)
        self.put(step("user:bob", 0, "access"), step("user:bob", 5, "exec", 3))
        riskbook.forget("ab12ab12", now=self.at(5))

    def kinds(self, day):
        return [f["kind"] for f in riskbook.findings(self.at(day))]

    def test_there_and_back(self):
        self.put(step("user:zoe", 200, "exec"))
        self.assertEqual(self.kinds(200), ["risk_book_clock"])
        self.assertEqual(self.kinds(200.1), [])   # once
        riskbook.reset()
        self.assertEqual(self.kinds(6), [])
        book = riskbook._mem["book"]
        self.assertEqual((sorted(book["subjects"]), list(book["forgot"])), (["user:bob", "user:zoe"], ["ab12ab12"]))
        self.assertEqual(book["subjects"]["user:zoe"][0]["l"], int(self.at(6).timestamp()))   # not a step of the future

    def test_with_the_date_behind_a_new_step_stays(self):
        self.put(step("user:zoe", -200, "exec"))
        self.assertEqual(self.kinds(-200), [])
        self.assertEqual(sorted(riskbook._mem["book"]["subjects"]), ["user:bob", "user:zoe"])

    def test_a_date_that_holds_is_the_date(self):
        self.assertEqual(self.kinds(200), ["risk_book_clock"])
        self.seen = 3600.0
        self.assertEqual(self.kinds(200.1), [])
        self.assertIn("user:bob", riskbook._mem["book"]["subjects"])
        riskbook.reset()
        self.seen = 86400.0
        self.assertEqual(self.kinds(201), [])
        riskbook.add([step("user:zoe", 201, "exec")], self.at(201))
        self.assertEqual(list(riskbook._mem["book"]["subjects"]), ["user:zoe"])

    def test_a_server_that_runs_moves_on_day_by_day(self):
        for day in range(6, 100):
            self.assertEqual(self.kinds(day), [])
        riskbook.add([step("user:zoe", 99, "exec")], self.at(99))
        self.assertEqual(list(riskbook._mem["book"]["subjects"]), ["user:zoe"])

    def test_made_again_with_the_date_ahead(self):
        now = datetime.now(timezone.utc)
        riskbook.add([{**step("user:bob", 1, "exec", 3), "at": (now - timedelta(days=9)).isoformat()}], now)
        os.unlink(os.path.join(self.d, "riskbook.json"))
        riskbook.reset()
        self.assertEqual([f["kind"] for f in riskbook.findings(now + timedelta(days=200))], ["risk_book_tamper"])
        self.assertIn("user:bob", riskbook._mem["book"]["subjects"])


class Seal(Book):
    def fill(self):
        self.put(step("user:bob", 0, "access"), step("user:bob", 30, "exec"), step("user:bob", 60, "privesc", 3))

    def path(self, name="riskbook.json"):
        return os.path.join(self.d, name)

    def test_what_is_written_reads_back(self):
        self.fill()
        self.assertEqual(os.stat(self.path("riskbook.key")).st_mode & 0o777, 0o600)
        riskbook.reset()
        self.assertEqual(riskbook.findings(self.at(60)), [])
        self.assertIsNotNone(self.story("bob", 60))

    def test_changed_removed_or_older_is_said_and_made_again(self):
        now = datetime.now(timezone.utc)
        for i, cls, sev in ((60, "access", 2), (30, "exec", 2), (1, "privesc", 3)):
            at = now - timedelta(days=i)
            riskbook.add([{**step("user:bob", i, cls, sev), "at": at.isoformat()}], now)
            if i == 30:
                shutil.copy(self.path(), self.path("old"))

        def edit():
            d = json.load(open(self.path()))
            d["subjects"] = {}
            json.dump(d, open(self.path(), "w"))
        for change, live in ((edit, True), (edit, False), (lambda: os.unlink(self.path()), True),
                             (lambda: os.unlink(self.path()), False), (lambda: os.unlink(self.path("riskbook.key")), False),
                             (lambda: shutil.copy(self.path("old"), self.path()), True),
                             (lambda: shutil.copy(self.path("old"), self.path()), False)):
            with self.subTest(change=change, live=live):
                change()
                if not live:
                    riskbook.reset()
                kinds = [f["kind"] for f in riskbook.findings(now)]
                self.assertEqual(kinds, ["risk_book_tamper"])
                self.assertEqual(riskbook.story_of("bob", 1, now)["classes"], ["access", "exec", "privesc"])
                self.assertEqual(riskbook.findings(now), [])
                riskbook.reset()
                self.assertEqual(riskbook.findings(now), [])

    def test_what_a_person_took_out_stays_out_when_it_is_made_again(self):
        now = datetime.now(timezone.utc)
        s = {**step("user:bob", 1, "privesc", 3), "at": (now - timedelta(days=1)).isoformat()}
        riskbook.add([s, {**step("user:bob", 5, "exec", 3), "at": (now - timedelta(days=5)).isoformat()}], now)
        riskbook.forget(s["fp"], now=now)
        os.unlink(self.path())
        riskbook.reset()
        riskbook.findings(now)
        self.assertEqual([x["c"] for x in riskbook._mem["book"]["subjects"]["user:bob"]], ["exec"])

    def test_no_room_for_the_book_is_not_a_change_of_it(self):
        now = datetime.now(timezone.utc)
        steps = [{**step("user:bob", 9 - i, c, 3), "at": (now - timedelta(days=9 - i)).isoformat()}
                 for i, c in enumerate(("access", "exec", "privesc"))]
        riskbook.add(steps[:1], now)
        with mock.patch("arx.config.write_json", lambda *a, **k: False):
            riskbook.add(steps[1:2], now)
        self.assertEqual(self.logged(), 1)
        self.assertEqual(riskbook.findings(now), [])   # room again: the book first, and then its line
        self.assertEqual(self.logged(), 2)
        with mock.patch("arx.config.write_json", lambda *a, **k: False):
            riskbook.add(steps[2:], now)
        riskbook.reset()
        self.assertEqual(riskbook.findings(now), [])

    def test_what_waits_for_room_is_not_lost_when_the_book_is_read_again(self):
        now = datetime.now(timezone.utc)
        riskbook.add([{**step("user:bob", 0, "access"), "at": now.isoformat()}], now)
        with mock.patch("arx.config.write_json", lambda *a, **k: False):
            riskbook.add([{**step("user:bob", 0, "exec"), "at": now.isoformat()}], now)
        os.unlink(self.path())
        self.assertEqual([f["kind"] for f in riskbook.findings(now)], ["risk_book_tamper"])
        self.assertEqual({s["c"] for s in riskbook._mem["book"]["subjects"]["user:bob"]}, {"access", "exec"})
        self.assertEqual(self.logged(), 2)
        riskbook.reset()
        self.assertEqual(riskbook.findings(now), [])

    def logged(self):
        with open(response._incidents_path()) as f:
            return sum(json.loads(x)["kind"] == "risk_step" for x in f)

    def test_what_a_person_accepted_before_it_was_a_step(self):
        now = datetime.now(timezone.utc)
        s = {**step("user:bob", 1, "privesc", 3), "at": now.isoformat()}
        for _ in range(2):
            riskbook.forget(s["fp"], now=now)
        self.assertEqual(riskbook._mem["book"]["seq"], 1)
        os.unlink(self.path())
        riskbook.reset()
        riskbook.findings(now)
        riskbook.add([s], now)
        self.assertEqual(riskbook._mem["book"]["subjects"], {})

    def test_the_other_process_only_reads_it(self):
        self.fill()
        with open(self.path(), "a") as f:
            f.write(" ")
        before = open(self.path()).read()
        riskbook.reset()
        self.story("bob", 60)
        self.assertEqual(open(self.path()).read(), before)


class FromTheChain(ib.Base):
    """What intrusion.note leaves in the book."""
    def setUp(self):
        super().setUp()
        riskbook.reset()
        self.addCleanup(riskbook.reset)

    def note(self, *finds, now=T0):
        d = intrusion.note(list(finds), now, {"actors": {}, "contained": []})
        return d, riskbook._mem["book"]["subjects"] if riskbook._mem["book"] else {}

    def test_an_access_with_its_network(self):
        _d, subjects = self.note({"kind": "login_users", "sev": "high", "detail": "x",
                                  "target": {"user": "test@192.0.2.8"}, "fp_key": "a"})
        s, = subjects["user:test"]
        self.assertEqual((s["c"], s["k"], s["s"]), ("access", "login_users", 3))

    def test_the_session_of_an_access_and_of_a_change(self):
        from arx.modules import sensors
        access = {"kind": "login_users", "sev": "high", "detail": "x", "target": {"user": "test@192.0.2.8"}, "fp_key": "a"}
        change = {"kind": "integrity", "sev": "crit", "detail": "x", "fp_key": "b",
                  "target": {"file": "sudoers_d", "path": "/etc/sudoers.d/x"}, "by": [{"auid": "1000", "uid": "0", "ses": "7"}]}
        with mock.patch.object(sensors, "login_session", lambda u, ip: {"auid": "1000", "ses": "7"}), \
                mock.patch.object(intrusion, "_name_of_uid", lambda u: "test" if str(u) == "1000" else "root"):
            _d, subjects = self.note(access, change)
        refs = [set(s["r"]) & {riskbook.session_ref("7")} for s in subjects["user:test"]]
        self.assertEqual(refs, [{riskbook.session_ref("7")}] * 2)
        for none in (None, "", "?", "4294967295", "-1"):
            self.assertIsNone(riskbook.session_ref(none))

    def test_a_program_of_a_service(self):
        f = {"kind": "fileless_exec", "sev": "high", "detail": "x", "target": {"pid": 5150, "pids": [5150]}, "fp_key": "b"}
        with mock.patch("arx.modules.sensors._unit_of_pid", lambda pid: "nginx.service"):
            _d, subjects = self.note(f)
        self.assertEqual(list(subjects), ["unit:nginx.service"])

    def test_root_without_session_or_service_is_nobody(self):
        f = {"kind": "fileless_exec", "sev": "high", "detail": "x", "target": {"pid": 777, "pids": [777]}, "fp_key": "c"}
        with mock.patch("arx.modules.sensors._unit_of_pid", lambda pid: None):
            _d, subjects = self.note(f)
        self.assertEqual(subjects, {})

    def test_what_the_hunter_says_is_not_a_step(self):
        _d, subjects = self.note({"kind": "ai_hunt", "sev": "high", "detail": "x", "target": {"user": "test"}, "fp_key": "d"})
        self.assertEqual(subjects, {})


class Said(Book):
    def test_the_lines_that_go_out_say_whose_step_and_which(self):
        from arx.export import schema
        self.put(step("user:bob", 0, "privesc", 3))
        riskbook.forget_subject("user:bob", "ana", self.at(1))
        with open(response._incidents_path()) as f:
            out = {e["kind"]: e["detail"] for e in map(schema.event_of, map(json.loads, f))}
        self.assertEqual(out["risk_step"], "registro de 90 días: user:bob, un paso de escalada de privilegios (integrity)")
        self.assertEqual(out["risk_forgot"], "registro de 90 días: user:bob, pasos que ya no cuentan: 1")

    def test_the_story_of_an_account_is_one_of_its_signals(self):
        from arx.modules import users
        fact = users.signal_fact({"code": "slow_story", "text": "x", "evidence": {"classes": ["access", "exec"]}})
        more = users.signal_fact({"code": "slow_story", "text": "y", "evidence": {"classes": ["access", "c2", "exec"]}})
        self.assertNotEqual(fact, more)
        self.put(step("user:bob", 0, "access"), step("user:bob", 30, "exec", 3))
        with mock.patch.object(users, "load_known", lambda: {"accounts": {"bob": {"uid": 1}}}):
            users.accept_signals("bob", [fact], "ana")
        self.assertEqual(riskbook._mem["book"]["subjects"], {})

    def test_the_accounts_are_looked_at_again_when_the_book_changes(self):
        before = riskbook.mark(T0.timestamp())
        self.put(step("user:bob", 0, "access"))
        self.assertEqual(riskbook.mark(T0.timestamp()), before)
        self.put(step("user:bob", 0.1, "exec"))
        self.assertNotEqual(riskbook.mark(T0.timestamp()), before)


if __name__ == "__main__":
    unittest.main()

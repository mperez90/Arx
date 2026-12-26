"""0.1.3 · lo habitual de cada cuenta, del registro de acciones: qué es una primera vez, cuándo se apunta y qué trabajo
normal no se apunta nunca (Ansible, copias nocturnas, quien administra a diario)."""
import datetime
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx.modules import accthabits, actionlog, actions, contain, response, riskbook, sessexec, users  # noqa: E402

DAY = 86400
TODAY = datetime.datetime(2026, 11, 20, 10, 0).timestamp()


def did(what, obj, t, user="ana", sure=actionlog.STRONG, **who):
    return {"kind": "action", "what": what, "object": obj, "certainty": sure,
            "who": {"loginuid": 1000, "user": user, "ses": 3, **who}, "when": {"t": t}}


def sudo(cmd, t, **k):
    return did("sudo", {"command": cmd}, t, **k)


def ssh(host, t, **k):
    return did("ssh_out", {"host": host}, t, **k)


def ran(path, t, **k):
    return did("exec_file", {"path": path}, t, **k)


class Base(unittest.TestCase):
    level = 1

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        for p in (mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": d.name + "/c", "ARX_STATE_DIR": d.name + "/s"}),
                  mock.patch.object(response, "record", side_effect=lambda e, *a, **k: self.lines.append(e)),
                  mock.patch.object(users, "load_known", side_effect=lambda: {"accounts": self.known})):
            p.start()
            self.addCleanup(p.stop)
        self.lines, self.known = [], {"ana": {"uid": 1000, "level": self.level}}
        self.st = {"ssh_since": TODAY - 80 * DAY}
        accthabits.reset()
        riskbook.reset()
        self.addCleanup(accthabits.reset)
        self.addCleanup(riskbook.reset)

    def habit(self, days=40, cmds=("/usr/bin/apt update",), hours=(9, 11, 16), user="ana"):
        """Lo de cada día, hasta ayer."""
        self.see([sudo(c, TODAY - n * DAY + (h - 10) * 3600, user=user)
                  for n in range(days, 0, -1) for h in hours for c in cmds])

    def see(self, acts, now=None):
        return accthabits.observe(acts, self.st, now or max((a["when"]["t"] for a in acts), default=TODAY))


class Usual(Base):
    def test_one_first_time_is_an_ordinary_day(self):
        self.habit()
        self.assertEqual(self.see([sudo("/usr/bin/find / -name x", TODAY)]), [])
        self.assertEqual(self.see([sudo("/usr/bin/vim /etc/hosts", TODAY + 60)]), [])
        self.assertEqual(self.lines, [])

    def test_two_kinds_in_a_week_are_one_step(self):
        self.habit()
        self.see([sudo("/usr/bin/find / -name x", TODAY - 2 * DAY)])
        got = self.see([ssh("db.example.net", TODAY), ssh("db2.example.net", TODAY + 5)])
        self.assertEqual([(v["user"], v["step"], v["ask"]) for v in got], [("ana", True, False)])
        self.assertEqual([x["kind"] for x in self.lines], ["account_habit", "risk_step"])
        self.assertIn("find", self.lines[0]["detail"])
        self.assertIn("ssh a db.example.net", self.lines[0]["detail"])
        self.assertIn(self.lines[0]["target"]["fp"], repr(riskbook._peek(TODAY)))

    def test_far_apart_they_are_not(self):
        self.habit()
        self.see([sudo("/usr/bin/find /", TODAY - 9 * DAY)])
        self.assertEqual(self.see([ssh("db.example.net", TODAY)]), [])

    def test_another_hour(self):
        self.habit()
        night = TODAY - 7 * 3600
        got = self.see([sudo("/usr/bin/apt update", night), sudo("/usr/bin/passwd -l x", night + 60)])
        self.assertEqual(got[0]["today"], ["hour", "priv"])
        self.assertTrue(got[0]["ask"])

    def test_little_history_says_nothing(self):
        self.habit(days=10)
        self.assertEqual(self.see([sudo("/usr/bin/find /", TODAY), ssh("a.example.net", TODAY),
                                   ran("/opt/x/y", TODAY)]), [])

    def test_the_machines_wait_until_they_have_been_written_for_a_while(self):
        self.st["ssh_since"] = TODAY - 3 * DAY
        self.habit()
        self.assertEqual(self.see([sudo("/usr/bin/find /", TODAY), ssh("a.example.net", TODAY)]), [])

    def test_a_change_window_of_arx_is_not_strange_and_is_learned(self):
        self.habit()
        acts = [sudo("/usr/bin/find /", TODAY, arx_account="ana"), ssh("a.example.net", TODAY, arx_account="ana")]
        self.assertEqual(self.see(acts), [])
        self.assertEqual(self.see([sudo("/usr/bin/find /", TODAY + 60), ssh("a.example.net", TODAY + 60)]), [])

    def test_what_is_not_tied_to_a_session_does_not_count(self):
        self.habit()
        self.assertEqual(self.see([sudo("/usr/bin/find /", TODAY, sure=actionlog.WEAK),
                                   ssh("a.example.net", TODAY, loginuid=None),
                                   ran("/opt/x/y", TODAY, service=True)]), [])


class Work(Base):
    """Trabajo normal: ni una línea."""
    def test_automation_every_hour(self):
        acts = [a for n in range(60 * 24, -1, -1) for a in
                (sudo(f"/bin/sh -c echo {n}; /usr/bin/python3", TODAY - n * 3600, user="ansible"),
                 ran(f"/tmp/ansible-tmp-{n}/x.py", TODAY - n * 3600, user="ansible"))]
        self.assertEqual(self.see(acts), [])

    def test_automation_that_learns_a_module(self):
        acts = [sudo("/bin/sh -c x", TODAY - n * 3600, user="ansible") for n in range(60 * 24, -1, -1)]
        self.assertEqual(self.see([*acts, sudo("/usr/sbin/ufw reload", TODAY + 1, user="ansible")]), [])

    def test_copies_at_night(self):
        acts = [a for n in range(80, -1, -1) for a in
                (sudo("/usr/bin/rsync -a /srv /b", TODAY - n * DAY - 7 * 3600, user="copias"),
                 ssh("nas.example.net", TODAY - n * DAY - 7 * 3600 + 60, user="copias"))]
        self.assertEqual(self.see(acts), [])

    def test_who_administers_and_varies(self):
        """Una orden nueva cada pocos días es lo habitual en quien administra: con otra cosa suelta, tampoco."""
        self.habit()
        acts = [sudo(f"/usr/bin/tool{n}", TODAY - n * DAY) for n in range(24, -1, -3)]
        self.assertEqual(self.see([*acts, ssh("new.example.net", TODAY)]), [])


class After(Base):
    """Tras un arranque lo habitual sale del registro, sin repetir lo dicho."""
    def test_from_the_log(self):
        acts = [sudo("/usr/bin/apt update", TODAY - n * DAY) for n in range(40, 0, -1)]
        acts += [sudo("/usr/bin/find /", TODAY - 60), ssh("a.example.net", TODAY - 50)]
        with mock.patch.object(accthabits, "_replay", return_value=iter(acts)):
            self.assertEqual(self.see([], TODAY), [])
        self.assertEqual(self.lines, [])
        self.assertEqual(self.see([ssh("b.example.net", TODAY)]), [])   # today's was said before the restart
        self.assertEqual(len(self.see([ssh("c.example.net", TODAY + DAY)])), 1)

    def test_read_in_stretches_and_what_comes_meanwhile_waits(self):
        acts = [sudo("/usr/bin/apt update", TODAY - n * DAY / 10) for n in range(400, 0, -1)]
        with mock.patch.object(accthabits, "_replay", return_value=iter(acts)), \
                mock.patch.object(accthabits, "LOAD_S", 0), \
                mock.patch.object(accthabits._load, "__defaults__", (0.0,)):
            new = [sudo("/usr/bin/find /", TODAY), ssh("a.example.net", TODAY)]
            self.assertEqual(self.see(new), [])
            self.assertFalse(accthabits._S["ready"])
            for _ in range(9):
                got = self.see([], TODAY)
                if got:
                    break
        self.assertEqual(len(got), 1)

    def test_the_files_of_the_log_are_those_of_when_it_began(self):
        days = [sudo("/usr/bin/apt update", TODAY - n * DAY) for n in (3, 2, 1)]
        paths = [Path(os.environ["ARX_STATE_DIR"]) / n for n in ("a.jsonl", "b.jsonl", "live.jsonl")]
        paths[0].parent.mkdir(parents=True, exist_ok=True)
        for p, a in zip(paths, days):
            p.write_text(json.dumps(a) + "\n")
        with mock.patch.object(actionlog, "files", return_value=paths), \
                mock.patch.object(actionlog, "live_path", return_value=paths[2]):
            for size in (accthabits.OPEN_MAX, 1):
                with mock.patch.object(accthabits, "OPEN_MAX", size):
                    self.assertEqual([a["when"]["t"] for a in accthabits._replay(TODAY)], [a["when"]["t"] for a in days])
            gen = accthabits._replay(TODAY)
            got = [next(gen)]
            os.rename(paths[2], paths[2].with_name("c.jsonl"))   # se cierra el día a mitad
            os.unlink(paths[1])
            paths[2].write_text(json.dumps(sudo("/usr/bin/id", TODAY)) + "\n")
            self.assertEqual([a["when"]["t"] for a in [*got, *gen]], [a["when"]["t"] for a in days])
            # el fichero vivo cambió de nombre entre abrirlo y pedir la lista: se lee una vez
            os.link(paths[2], paths[1])
            self.assertEqual(len(list(accthabits._replay(TODAY))), 2)

    def test_the_real_log(self):
        actionlog.append([sudo("/usr/bin/apt update", TODAY - n * DAY) for n in range(40, 0, -1)], TODAY)
        self.assertEqual(self.see([], TODAY), [])
        self.assertEqual(list(accthabits._S["acc"]["ana"]["priv"]), ["apt"])
        self.assertEqual(len(accthabits._S["acc"]["ana"]["days"]), 40)

    def test_cost(self):
        acts = [sudo(f"/usr/bin/t{n % 40}", TODAY - (50000 - n) * 60, user=f"u{n % 20}") for n in range(50000)]
        t0 = time.process_time()
        with mock.patch.object(accthabits, "_replay", return_value=iter(acts)), \
                mock.patch.object(accthabits._load, "__defaults__", (60.0,)):
            self.see([], TODAY)
        self.assertLess(time.process_time() - t0, 3.0)


class Machines(Base):
    def dest(self, *argv):
        return sessexec.ssh_dest(["ssh", *argv])

    def test_where_an_ssh_goes(self):
        for argv in (["h.example.net"], ["ana@H.example.net"], ["-p", "22", "h.example.net", "uptime", "-v"],
                     ["-vvp22", "-i", "k", "h.example.net"], ["-oHostName=h.example.net", "alias"],
                     ["-o", "hostname h.example.net", "alias"], ["ssh://ana@h.example.net:22/"],
                     ["-J", "j.example.net", "--", "h.example.net", "ls"], ["-Nf", "-L", "1:a:2", "h.example.net"],
                     ["h.example.net", "-p", "22"]):
            self.assertEqual(self.dest(*argv), "h.example.net", argv)
        self.assertEqual(self.dest("ssh://[2001:db8::1]:22"), "2001:db8::1")
        self.assertEqual(self.dest("ana@2001:db8::1"), "2001:db8::1")
        for argv in ([], ["-V"], ["-Q", "cipher"], ["-G", "h"], ["-O", "exit", "h"], ["-p"], ["a b"], ["x\n"],
                     ["h" * 300], ["-o", "HostName", "--"]):
            self.assertIsNone(self.dest(*argv), argv)

    def test_one_record_per_machine_and_session(self):
        """La línea de órdenes puede llegar después del exec: el destino se lee al tenerla."""
        sessexec.clear()
        self.addCleanup(sessexec.clear)
        def rec(argv, ses=3, m=0.0):
            return {"kind": "ssh", "exe": "/usr/bin/ssh", "argv": argv, "loginuid": 1000, "ses": ses, "pid": 5,
                    "start": 1, "t": TODAY, "_m": 1000.0 + m}
        with sessexec._lock:
            for r in (rec(["ssh", "a"]), rec(["ssh", "a", "ls"], m=5), rec(None), rec(["ssh", "-V"]),
                      rec(["ssh", "b"]), rec(["ssh", "a"], ses=4)):
                sessexec._push(r)
        got = sessexec.take(1001.0)
        self.assertEqual([(r["host"], r["ses"]) for r in got], [("a", 3), ("b", 3), ("a", 4)])
        self.assertEqual(sessexec.take_dropped(), {})

    def test_a_known_machine_is_not_a_line_again(self):
        self.assertEqual(accthabits.new_dest("ana", "a", TODAY), "a")
        self.assertIsNone(accthabits.new_dest("ana", "a", TODAY + 1))
        self.see([ssh("a", TODAY)])
        self.assertIsNone(accthabits.new_dest("ana", "a", TODAY + DAY))
        self.assertEqual(accthabits.new_dest("eva", "a", TODAY + DAY), "a")
        self.assertEqual(accthabits.new_dest("ana", "a", TODAY + 31 * DAY), "a")

    def test_many_machines_in_a_day_end_in_one_line(self):
        got = [accthabits.new_dest("ana", f"h{n}", TODAY) for n in range(500)]
        self.assertEqual(len([g for g in got if g]), accthabits.DEST_DAY_MAX + 1)
        self.assertEqual([g for g in got if g][-1], accthabits.MANY)
        self.assertIn("muchas", actionlog.describe(ssh(accthabits.MANY, TODAY)))

    def test_one_line_per_machine_from_the_exec_watcher(self):
        recs = [{"kind": "ssh", "exe": "/usr/bin/ssh", "argv": ["ssh", h], "host": h, "loginuid": 1000, "ses": 3,
                 "slice_uid": 1000, "pinned": True, "pid": 5, "start": 1, "euid": 1000, "t": TODAY, "boot": 1.0}
                for h in ("a", "a", "b")]
        out = []
        with mock.patch.object(sessexec, "take", return_value=recs), \
                mock.patch.object(actionlog, "user_name", return_value="ana"):
            actionlog._from_execs({}, TODAY, out)
        self.assertEqual([(a["what"], a["object"]["host"]) for a in out], [("ssh_out", "a"), ("ssh_out", "b")])


class Asks(Base):
    level = 3
    cfg = {"accounts": {"unusual_visit": "ask"}}
    hold = {"accounts": {"unusual_visit": "hold"}}

    def visit(self):
        self.habit()
        self.assertTrue(self.see([sudo("/usr/bin/find /", TODAY), ssh("a.example.net", TODAY)])[0]["ask"])

    def ask(self, cfg, now=TODAY, enforce=True, reach=True):
        with mock.patch.object(actionlog, "load_state", return_value=self.st), \
                mock.patch.object(accthabits, "_answerable", return_value=reach):
            return accthabits.findings(cfg, enforce, now)

    def frozen(self, now=TODAY + 400, **k):
        """Lo que hace el barrido sin respuesta: (hallazgos, contenciones pedidas)."""
        pl = {"user": "ana", "uid": 1000, "refusal": None, "items": [
            {"id": "freeze", "kind": "freeze", "available": True, "default": True, "danger": k.pop("danger", None)}]}
        with mock.patch.object(contain, "plan", return_value=pl), \
                mock.patch.object(contain, "apply", return_value={"done": [{"id": "freeze", "ok": True}]}) as ap:
            return self.ask(self.hold, now, **k), ap.call_args_list

    def test_only_when_it_is_asked_for(self):
        self.visit()
        self.assertEqual(self.ask({}), [])
        self.assertEqual(self.ask({"accounts": {"unusual_visit": "x"}}), [])
        (f,) = self.ask(self.cfg)
        self.assertEqual((f["kind"], f["sev"]), ("account_unusual", "med"))
        self.assertEqual(self.ask(self.cfg), [])
        offers = [o["action"] for o in actions.offers(f, {})]
        self.assertIn("legit", offers)
        self.assertIn("contain", offers)

    def test_a_restart_does_not_ask_again(self):
        self.visit()
        actionlog._save_state(self.st)

        def ask(now):
            actionlog._st_cache.update(sig=None, st=None)   # otro proceso: lo que hay es lo escrito
            with mock.patch.object(accthabits, "_answerable", return_value=True):
                return accthabits.findings(self.cfg, True, now)
        self.assertEqual(len(ask(TODAY)), 1)
        self.assertEqual(ask(TODAY + 60), [])
        with mock.patch.object(actionlog, "_save_state") as save:
            self.assertEqual(ask(TODAY + 120), [])
        save.assert_not_called()   # sin nada nuevo no se escribe

    def test_without_answer_the_sessions_wait_frozen(self):
        self.visit()
        (f,) = self.ask(self.hold)
        self.assertIn("5 minutos", f["why"])
        self.assertEqual(self.frozen(TODAY + 60), ([], []))
        got, calls = self.frozen()
        self.assertEqual([x["kind"] for x in got], ["account_unusual"])
        self.assertEqual([i["id"] for i in calls[0].args[1]], ["freeze"])
        self.assertEqual(self.frozen(TODAY + 900), ([], []))

    def test_what_stops_it(self):
        for k in ({"enforce": False}, {"reach": False}, {"danger": "last_admin"}):
            with self.subTest(k):
                self.st = {"ssh_since": TODAY - 80 * DAY}
                accthabits.reset()
                self.visit()
                self.ask(self.hold)
                self.assertEqual(self.frozen(**k), ([], []))

    def test_an_answer_stops_it(self):
        self.visit()
        (f,) = self.ask(self.hold)
        self.known["ana"]["signals_ok"] = f["target"]["signals"]
        self.assertEqual(self.frozen(), ([], []))

    def test_legitimate_leaves_the_book_and_thaws(self):
        self.visit()
        (fact,) = self.ask(self.hold)[0]["target"]["signals"]
        mine = {"by": accthabits._by(fact), "last_by": accthabits._by(fact)}
        with mock.patch.object(contain, "load", return_value={"ana": mine}), \
                mock.patch.object(contain, "undo_all", return_value=[("freeze", True, "")]) as undo:
            self.assertTrue(accthabits.accept("ana", [fact], "eva"))
            undo.assert_called_once_with("ana", "eva")
        self.assertEqual(riskbook._peek(TODAY)["subjects"].get("user:ana", []), [])
        for rec in ({**mine, "last_by": "eva"}, {"by": "eva", "last_by": "eva"}):
            with mock.patch.object(contain, "load", return_value={"ana": rec}), \
                    mock.patch.object(contain, "undo_all") as undo:
                accthabits.accept("ana", [fact], "eva")
                undo.assert_not_called()


if __name__ == "__main__":
    unittest.main()

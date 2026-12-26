"""What a service asks about the machine (svcrecon.py): what counts as a question, what is a habit, what reaches the book,
and that it never says anything on its own."""
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _intrusion_base as ib  # noqa: E402

from arx import kinds  # noqa: E402
from arx.modules import born, execwatch, intrusion, profile, response, riskbook, svcrecon  # noqa: E402

NOW = 1_800_000_000.0
DAY = 86400
WEB = "system.slice/web.service"
VISIT = [["id"], ["uname", "-a"], ["ss", "-tlnp"], ["ps", "aux"], ["df", "-h"], ["getent", "passwd"], ["hostname"],
         ["lscpu"]]


def ran(argv, s=0.0, unit=WEB, user="web", exe=None):
    return {"pid": 4000, "start": int((1000 + s) * born.CLK_TCK), "exe": exe or f"/usr/bin/{argv[0]}", "argv": argv,
            "unit": unit, "user": user, "ppid": 0, "parent_exe": "/usr/bin/x"}


def visit(orders=VISIT, step=5.0, **k):
    return [ran(a, i * step, **k) for i, a in enumerate(orders)]


class Questions(unittest.TestCase):
    def ask(self, *argv, exe=None):
        return svcrecon.question(exe or f"/usr/bin/{argv[0]}", list(argv))

    def test_programs_that_ask(self):
        self.assertEqual(self.ask("id"), ("id", "account"))
        self.assertEqual(self.ask("ip", "a"), ("ip", "network"))
        self.assertEqual(self.ask("find", "/", "-perm", "-4000"), ("find", "permissions"))
        self.assertEqual(self.ask("cat", "/etc/passwd"), ("/etc/passwd", "files"))
        self.assertEqual(self.ask("w", exe="/usr/bin/w.procps"), ("w", "people"))
        self.assertEqual(self.ask("systemctl", "list-units"), ("systemctl", "processes"))
        for argv, about in ((["env"], "account"), (["mount"], "disks"), (["crontab", "-l"], "files"),
                            (["sudo", "-n", "-l"], "permissions"), (["dpkg", "-l"], "system")):
            self.assertEqual(self.ask(*argv)[1], about)
            self.assertEqual(svcrecon._about(self.ask(*argv)[0]), about)

    def test_the_same_programs_at_work(self):
        for argv in (["find", "/var/cache", "-mtime", "+3", "-delete"], ["cat", "/srv/app/x.txt"], ["ip"],
                     ["ip", "addr", "add", "192.0.2.1/24", "dev", "x"], ["env", "python3", "x.py"],
                     ["mount", "/dev/x", "/mnt"], ["systemctl", "restart", "x"], ["crontab", "x"], ["sudo", "id"],
                     ["dpkg", "-i", "x.deb"], ["python3", "x.py"], ["cat"]):
            self.assertIsNone(self.ask(*argv), argv)
        self.assertIsNone(svcrecon.question("", None))
        self.assertIsNone(svcrecon.question("/usr/bin/cat", None))

    def test_one_file_with_many_names(self):
        self.assertEqual(self.ask("id", exe="/usr/bin/busybox"), ("id", "account"))
        self.assertEqual(self.ask("busybox", "uname", exe="/usr/bin/busybox"), ("uname", "system"))
        self.assertEqual(self.ask("coreutils", "cat", "/etc/shadow", exe="/usr/bin/coreutils"), ("/etc/shadow", "files"))
        self.assertIsNone(self.ask("busybox", exe="/usr/bin/busybox"))


class Visits(unittest.TestCase):
    def setUp(self):
        svcrecon.reset()
        self.habits = {}
        p = mock.patch.object(execwatch, "_parent_is_manager", return_value=False)
        p.start()
        self.addCleanup(p.stop)

    def take(self, events, now=NOW):
        return svcrecon.take(events, self.habits, profile._OBSERVE_ONLY.match, now)

    def test_many_questions_in_minutes_are_a_visit(self):
        got = self.take(visit())
        self.assertEqual([(v["subject"], len(v["asked"])) for v in got], [("unit:web.service", svcrecon.NEED)])

    def test_the_visit_may_span_two_sweeps(self):
        v = visit()
        self.assertEqual(self.take(v[:4]), [])
        self.assertEqual(len(self.take(v[4:], NOW + 60)), 1)

    def test_few_repeated_slow_or_about_one_thing_are_not(self):
        self.assertEqual(self.take(visit(VISIT[:4] * 10)), [])
        svcrecon.reset()
        self.assertEqual(self.take(visit(step=200.0)), [])
        svcrecon.reset()
        self.habits.clear()
        self.assertEqual(self.take(visit([[n] for n in ("lsblk", "df", "findmnt", "blkid", "lscpu", "lspci", "lsmod",
                                                        "nproc", "free")])), [])

    def test_two_services_do_not_add_up(self):
        self.assertEqual(self.take(visit(VISIT[:4]) + visit(VISIT[4:], unit="system.slice/other.service")), [])

    def test_the_hourly_automation_and_the_nightly_copy_are_habits(self):
        for unit, every in (("system.slice/cron.service", 3600), ("system.slice/copies.service", DAY)):
            svcrecon.reset()
            got = [len(self.take(visit(unit=unit, user="root"), NOW + n * every)) for n in range(24 * 7 if every < DAY
                                                                                               else 30)]
            self.assertLessEqual(sum(got[DAY // every:]), 0, unit)   # from the second day on, nothing

    def test_what_is_new_after_a_habit_counts(self):
        for n in range(3):
            self.take(visit(VISIT[:3]), NOW + n * DAY)
        svcrecon.reset()
        more = [["whoami"], ["w"], ["netstat", "-an"]]
        self.assertEqual(self.take(visit(VISIT + more), NOW + 3 * DAY)[0]["asked"][0], "df")

    def test_the_maintenance_of_the_system_is_left_out(self):
        self.assertEqual(self.take(visit(unit="system.slice/apt-daily-upgrade.service", user="root")), [])
        with mock.patch.object(execwatch, "_parent_is_manager", return_value=True):
            self.assertEqual(self.take(visit()), [])
        self.assertEqual(self.habits, {})

    def test_a_scheduled_task_of_a_person_is_that_persons(self):
        cron = "system.slice/cron.service"
        with mock.patch.object(intrusion, "privilege", return_value="user"):
            self.assertEqual(self.take(visit(unit=cron, user="ana"))[0]["subject"], "user:ana")
        with mock.patch.object(intrusion, "privilege", return_value="service"):
            self.assertEqual(self.take(visit(unit=cron, user="www-data"))[0]["subject"], "unit:cron.service")

    def test_sizes_are_fixed(self):
        for n in range(svcrecon.SUBJECTS_MAX + 50):
            self.take([ran(["id"], unit=f"system.slice/s{n}.service")], NOW + n)
        self.assertLessEqual(len(self.habits), svcrecon.SUBJECTS_MAX)
        self.assertLessEqual(len(svcrecon._recent), svcrecon.RECENT_MAX)
        self.assertIn(f"s{svcrecon.SUBJECTS_MAX + 49}.service", self.habits)
        for a in "abcdefghijkl":
            for b in "abcdefghijkl":
                self.take([ran(["cat", f"/etc/{a}{b}-release"])], NOW + 9999)
        self.assertLessEqual(len(self.habits["web.service"]), svcrecon.HABITS_MAX)

    def test_a_damaged_habit_is_made_again(self):
        self.habits.update({"web.service": {"id": "x", "uname": [1]}, "b.service": 3})
        self.assertEqual(len(self.take(visit() + [ran(["id"], unit="system.slice/b.service")])), 1)

    def test_cost(self):
        events = [ran(VISIT[n % 8] if n % 2 else ["python3", "x.py"], n * 0.001, unit=f"system.slice/s{n % 40}.service")
                  for n in range(4000)]
        t = time.process_time()
        self.take(events)
        self.assertLess(time.process_time() - t, 0.5)


class InTheBook(ib.Base):
    def test_one_step_one_line_and_no_finding(self):
        svcrecon.reset()
        riskbook.reset()
        self.assertTrue(kinds.known("service_recon"))
        now = datetime.now(timezone.utc)
        with mock.patch.object(execwatch, "drain", return_value=visit()), \
                mock.patch.object(execwatch, "_parent_is_manager", return_value=False), \
                mock.patch.object(response, "record") as rec:
            st = {}
            self.assertEqual(profile._exec_events({}, now, {}, st), [])
            self.assertEqual(riskbook.findings(now + timedelta(days=1)), [])
        self.assertIn("web.service", st["asks"])
        said = [c.args[0] for c in rec.call_args_list if c.args[0]["kind"] == "service_recon"]
        self.assertEqual(len(said), 1)
        self.assertIn("web.service preguntó 8 cosas", said[0]["detail"])
        d = riskbook._peek(now.timestamp())
        self.assertEqual([(s["c"], s["k"], s["s"]) for s in d["subjects"]["unit:web.service"]],
                         [("discovery", "service_recon", 1)])

    def steps(self, subject, now, st):
        """Los pasos que deja en el libro la misma visita con ese perfil del servicio."""
        svcrecon.reset()
        riskbook.reset()
        with mock.patch.object(execwatch, "drain", return_value=visit()), \
                mock.patch.object(execwatch, "_parent_is_manager", return_value=False), \
                mock.patch.object(response, "record"):
            profile._exec_events({WEB: subject} if subject else {}, now, {}, st)
        return riskbook._peek(now.timestamp())["subjects"].get("unit:web.service") or []

    def test_a_service_that_is_being_learned_has_no_visit(self):
        now = datetime.now(timezone.utc)
        until = {"unit": "web.service", "status": "watching", "execs": [f"/usr/bin/{a[0]}" for a in VISIT]}
        st = {}
        self.assertEqual(self.steps({"unit": "web.service", "status": "observing"}, now, st), [])
        self.assertEqual(len(st["asks"]["web.service"]), len(VISIT))   # y sus preguntas ya son costumbre
        self.assertEqual(self.steps({**until, "exec_until": (now + timedelta(days=1)).isoformat()}, now, {}), [])
        self.assertEqual(len(self.steps({**until, "exec_until": (now - timedelta(days=1)).isoformat()}, now, {})), 1)


if __name__ == "__main__":
    unittest.main()

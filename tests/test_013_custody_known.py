"""0.1.3: the rooms and jobs of custody are Arx's own work. Neither their units nor the shell of the person are news, and
only those the gate asked for count: the name of a unit says nothing."""
import os
import sys
import time
import unittest
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import sdbus
from arx.modules import baseline, custody, kcover, recon, selfprotect

ROOM, JOB, ODD = (f"arx-custody-{n}.service" for n in ("a1b2c3", "job-d4e5f6", "0f0f0f"))
UP, SHELL = 5000001, 5000002                    # numbers no host gives out
AT = 1_800_000_000


class _Asked(unittest.TestCase):
    def setUp(self):
        self.rows = [{"unit": ROOM, "what": "room", "auid": 501, "wall": AT, "pid": UP, "joined": AT},
                     {"unit": JOB, "what": "hash", "auid": 501, "wall": AT}]
        self.answers, self.pids = True, {ROOM: str(UP), JOB: "0", ODD: "77"}
        for p in (mock.patch.dict(custody._units, silent=float("-inf"), since={}),
                  mock.patch.object(selfprotect, "ask_gate", side_effect=self.gate),
                  mock.patch.object(sdbus, "show", side_effect=self.show)):
            p.start()
            self.addCleanup(p.stop)

    def gate(self, req, **_k):
        self.assertEqual(req["op"], "custody_list")
        return {"ok": True, "ran": self.rows} if self.answers else None

    def show(self, unit, _props, *_a):
        pid = self.pids.get(unit)
        return None if pid is None else {"MainPID": pid}


class TheirUnits(_Asked):
    def test_the_ones_it_asked_for_are_its_own(self):
        self.assertEqual(custody.own_units(["ssh.service", ROOM, JOB, ODD]), {ROOM, JOB})

    def test_nobody_is_asked_without_one(self):
        self.assertEqual(custody.own_units(["ssh.service", "arx.service"]), set())
        selfprotect.ask_gate.assert_not_called()

    def test_another_process_under_that_name_is_not(self):
        self.pids[ROOM] = "78"
        self.assertEqual(custody.own_units([ROOM]), set())

    def test_the_one_that_does_not_present_itself_waits_only_a_moment(self):
        self.pids[JOB] = "79"
        self.assertEqual(custody.own_units([JOB]), {JOB})
        custody._units["since"][JOB] -= custody.UNIT_FRESH_S + 1
        self.assertEqual(custody.own_units([JOB]), set())

    def test_a_gate_that_does_not_answer_is_not_asked_each_time(self):
        self.answers = False
        self.assertEqual(custody.own_units([ROOM]), {ROOM})
        custody.own_units([ROOM])
        self.assertEqual(selfprotect.ask_gate.call_count, 1)
        custody._units["since"][ROOM] -= custody.UNIT_FRESH_S + 1
        self.assertEqual(custody.own_units([ROOM]), set())
        self.assertEqual(custody.own_units([]), set())
        self.assertEqual(custody._units["since"], {})

    def test_the_photo_of_the_services_goes_without_them(self):
        with mock.patch.object(recon, "collect_services", return_value=["ssh.service", ROOM, ODD]):
            got = baseline._services()
        self.assertEqual(len(got), 2)
        self.assertNotIn(ROOM, got)
        self.assertIn(ODD, got)


class TheirShell(_Asked):
    def setUp(self):
        super().setUp()
        self.exe = os.path.realpath(sys.executable)
        p = mock.patch.dict(kcover._state, {"login_wait": [], "login_starts": [], "login_owed": [], "custody_shells": set()})
        p.start()
        self.addCleanup(p.stop)

    def login(self, pid=SHELL, ppid=UP, new=501, at=AT + 3, exe=None, serial=9, old=4294967295):
        when = f"msg=audit({at}.123:{serial}):"
        return [f"type=LOGIN {when} pid={pid} uid=0 old-auid={old} auid={new} tty=(none) old-ses=4294967295 ses=7 res=1",
                f"type=SYSCALL {when} arch=c00000b7 syscall=64 success=yes exit=3 ppid={ppid} pid={pid} auid={new} uid=0 "
                f'gid=0 euid=0 comm="python3" exe="{exe or self.exe}" key="arx_login"']

    def found(self, *events):
        return kcover.login_records(list(events), [])

    def test_the_shell_of_the_room_is_not_told(self):
        self.assertEqual(self.found(self.login()), [])

    def test_it_counts_once_for_each_room(self):
        self.assertEqual(len(self.found(self.login(), self.login(pid=SHELL + 1, serial=10))), 1)
        self.assertEqual(len(self.found(self.login(pid=SHELL + 2, serial=11))), 1)

    def test_what_is_not_that_shell_is_told(self):
        for name, how in (("parent", {"ppid": UP + 9}), ("person", {"new": 502}), ("early", {"at": AT - 60}),
                          ("late", {"at": AT + custody.SHELL_S + 5}), ("program", {"exe": "/usr/bin/perl"}),
                          ("had a session", {"old": 502})):
            with self.subTest(name):
                self.assertEqual(len(self.found(self.login(**how))), 1)

    def test_a_job_opens_no_shell(self):
        self.rows[0]["what"] = "copy"
        self.assertEqual(len(self.found(self.login())), 1)

    def test_with_a_silent_gate_it_waits_and_then_it_is_told(self):
        self.answers = False
        self.assertEqual(self.found(self.login()), [])
        ((ev, _since),) = kcover._state["login_wait"]
        kcover._state["login_wait"] = [(ev, time.monotonic() - kcover.LOGIN_WAIT_S - 1)]
        with mock.patch("arx.modules.sensors._audit_new", return_value=[]):
            self.assertEqual(len(kcover.login_records()), 1)


if __name__ == "__main__":
    unittest.main()

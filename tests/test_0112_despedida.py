"""Arx 0.1.2: the guardian says it itself as it leaves (its last beat, the record, the notices) with the code it already
has loaded; the ExecStopPost of arx.service runs nothing of Arx (its program may be being replaced) and only leaves noted
a stop the guardian did not say, which the next start reports.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import ransomware, selfprotect, service  # noqa: E402


class TheStopPostRunsNothingOfArx(unittest.TestCase):
    def line(self):
        text = service.unit_text("/usr/bin/arx", enforce=True)
        got = [x for x in text.split("\n") if x.startswith("ExecStopPost=")]
        self.assertEqual(len(got), 1)
        return got[0].split("=", 1)[1]

    def test_only_absolute_system_paths_and_nothing_of_arx(self):
        cmd = self.line()
        self.assertTrue(cmd.startswith("-/bin/sh -c '"), cmd)
        self.assertNotIn("arx.pyz", cmd)
        self.assertNotIn("/usr/bin/arx", cmd)
        self.assertNotIn("python", cmd)
        for word in ("rm", "mkdir", "echo"):
            self.assertIn("/bin/" + word, cmd)
        self.assertNotIn("$(", cmd)
        self.assertNotIn("`", cmd)

    def run_post(self, env, said):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        script = self.line()[len("-/bin/sh -c '"):-1].replace("$$", "$").replace("/run/arx", d)
        if said:
            open(os.path.join(d, "goodbye"), "w").close()
        subprocess.run(["/bin/sh", "-c", script], env={**env, "PATH": "/usr/bin:/bin"}, check=True)
        return d

    def test_a_stop_the_guardian_said_leaves_nothing(self):
        d = self.run_post({"SERVICE_RESULT": "success", "EXIT_CODE": "exited", "EXIT_STATUS": "0"}, said=True)
        self.assertEqual(os.listdir(d), [])

    def test_a_stop_it_did_not_say_is_noted_with_what_systemd_told(self):
        d = self.run_post({"SERVICE_RESULT": "signal", "EXIT_CODE": "killed", "EXIT_STATUS": "KILL"}, said=False)
        with open(os.path.join(d, "stopped-unsaid"), encoding="ascii") as f:
            self.assertEqual(f.read().split(), ["signal", "killed", "KILL"])


class TheGuardianSaysItAsItLeaves(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ("GOODBYE", "UNSAID"):
            p = mock.patch.object(service, name, os.path.join(self.d, name.lower()))
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("arx.modules.life.LEAVING", [None])       # goodbye apunta por qué se va, y aquí nadie se va
        p.start()
        self.addCleanup(p.stop)

    def test_it_leaves_its_mark_and_does_what_the_stop_post_did(self):
        with mock.patch.object(service, "stopped", mock.Mock(return_value=0)) as st:
            service.goodbye("package")
        self.assertTrue(os.path.exists(service.GOODBYE))
        st.assert_called_once_with(in_guardian=True, left="package")

    def test_a_memory_restart_gives_its_last_beat(self):
        with mock.patch.object(service, "_final_beat") as fb, mock.patch.object(service, "stopped") as st:
            service.goodbye("memory")
        fb.assert_called_once_with("memory")
        st.assert_not_called()
        self.assertTrue(os.path.exists(service.GOODBYE))

    def test_the_relay_is_waited_for_even_if_the_rest_fails(self):
        told = mock.Mock()
        with mock.patch.object(service, "_tell_relay", lambda why: told), \
                mock.patch.object(service, "stopped", mock.Mock(side_effect=OSError("disk"))):
            with self.assertRaises(OSError):
                service.goodbye("package")
        told.join.assert_called_once_with(service.LEAVE_JOIN_S)

    def test_from_the_guardian_it_does_not_read_the_stop_posts_environment(self):
        with mock.patch.object(service, "_memory_restart", mock.Mock(side_effect=AssertionError("env"))), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "planned")), \
                mock.patch.object(service, "_final_beat"), mock.patch.object(service, "_restart_job", lambda: True), \
                mock.patch("arx.modules.response.record"), mock.patch("arx.modules.witness.pause_info", lambda: None):
            self.assertEqual(service.stopped(in_guardian=True), 0)

    def test_the_notice_says_why_it_left(self):
        for left, said in (("off", "arx protect off"), ("unlocked", "arx protect unlock"), ("package", "paquete de Arx")):
            recs, sent = [], []
            with self.subTest(left), mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "planned")), \
                    mock.patch.object(service, "_final_beat"), mock.patch.object(service, "_restart_job", lambda: False), \
                    mock.patch.object(service.runcmd, "run", lambda *a, **k: mock.Mock(stdout="running\n")), \
                    mock.patch.object(service, "_notify_and_record", lambda kind, text, send: sent.append(text)), \
                    mock.patch("arx.modules.response.record", recs.append), \
                    mock.patch("arx.modules.witness.pause_info", lambda: None):
                service.goodbye(left)
            self.assertIn(said, recs[0]["detail"])
            self.assertIn(said, sent[0])
            self.assertNotIn("?", recs[0]["detail"])

    def _left(self, left, status=None):
        from arx.modules import selfprotect
        recs, sent = [], []
        with mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "planned")), \
                mock.patch.object(service, "_final_beat"), mock.patch.object(service, "_restart_job", lambda: False), \
                mock.patch.object(service.runcmd, "run", lambda *a, **k: mock.Mock(stdout="running\n")), \
                mock.patch.object(service, "_notify_and_record", lambda kind, text, send: sent.append(kind)), \
                mock.patch.object(selfprotect, "ask_gate", lambda msg, *a, **k: status), \
                mock.patch.object(selfprotect, "gate_trusted", lambda st, *a, **k: bool(st and st.get("ours"))), \
                mock.patch("arx.modules.response.record", recs.append), \
                mock.patch("arx.modules.witness.pause_info", lambda: None):
            service.goodbye(left) if left else service.stopped(env={"SERVICE_RESULT": "success"})
        self.assertEqual(sent, ["self_stopped"])   # se avisa siempre
        return recs[0]["sev"]

    def test_a_stop_an_account_allowed_is_not_critical(self):
        self.assertEqual(self._left("unlocked"), "med")
        self.assertEqual(self._left("off", {"off_vouched": True, "ours": True}), "med")

    def test_any_other_stop_stays_critical(self):
        self.assertEqual(self._left(None), "crit")
        for st in (None, {}, {"ours": True}, {"off_vouched": True}, {"off_vouched": False, "ours": True}):
            with self.subTest(st):
                self.assertEqual(self._left("off", st), "crit")
        self.assertEqual(self._left("other"), "crit")

    def test_the_next_start_reports_a_stop_that_was_not_said(self):
        with open(service.UNSAID, "w", encoding="ascii") as f:
            f.write("signal killed KILL\n")
        recs = []
        with mock.patch("arx.modules.response.record", recs.append):
            got = service.report_unsaid()
        self.assertEqual((got["sev"], got["result"], got["exit_code"], got["exit_status"]),
                         ("crit", "signal", "killed", "KILL"))
        self.assertEqual(len(recs), 1)
        self.assertFalse(os.path.exists(service.UNSAID))
        self.assertIsNone(service.report_unsaid())

    def test_what_is_noted_is_read_as_plain_words_only(self):
        with open(service.UNSAID, "wb") as f:
            f.write(b"$(reboot) \xff;rm -rf / " + b"x" * 300)
        with mock.patch("arx.modules.response.record"):
            got = service.report_unsaid()
        self.assertEqual((got["result"], got["exit_code"]), ("?", "?"))

    def test_it_lets_go_of_what_it_watches_before_it_leaves_the_kernel_set(self):
        done = []
        policy = selfprotect.StopPolicy({}, unit="arx.service", on_leave=lambda why: done.append(("goodbye", why)),
                                        before_leave=lambda: done.append("let go"))
        with mock.patch.object(selfprotect, "guardian_leave_secrets", lambda why: done.append(("set", why))), \
                mock.patch.object(selfprotect, "exit_now", lambda code, budget, first=None: first()):
            policy.leave("off")
            self.assertEqual(done, ["let go", ("set", "off"), ("goodbye", "off")])
            done.clear()
            policy.before_leave = mock.Mock(side_effect=OSError("x"))
            policy.leave("off")                                                  # un fallo ahí no impide irse
            self.assertEqual(done, [("set", "off"), ("goodbye", "off")])

    def test_the_watch_of_writes_lets_go_of_its_group_and_waits_for_its_reader(self):
        gone, retired = threading.Event(), []

        def reader():
            gone.wait(5)
        state = {**ransomware._state, "mode": "on", "fd": 90}
        self.addCleanup(ransomware._stop.clear)
        with mock.patch.object(ransomware, "_state", state), mock.patch.object(ransomware, "_reader", [None]), \
                mock.patch.object(ransomware.fanfd, "retire", lambda fd: (retired.append(fd), gone.set())):
            self.assertTrue(ransomware.let_go())                                 # sin lector, nada que esperar
            self.assertEqual(retired, [])
            ransomware._reader[0] = t = threading.Thread(target=reader, daemon=True)
            t.start()
            self.assertTrue(ransomware.let_go())
            self.assertEqual((retired, t.is_alive(), ransomware._stop.is_set()), ([90], False, True))

    def test_it_does_not_wait_forever_for_that_reader(self):
        gone = threading.Event()
        self.addCleanup(gone.set)
        self.addCleanup(ransomware._stop.clear)
        t = threading.Thread(target=lambda: gone.wait(5), daemon=True)
        t.start()
        with mock.patch.object(ransomware, "_state", {**ransomware._state, "mode": "off"}), \
                mock.patch.object(ransomware, "_reader", [t]):
            self.assertFalse(ransomware.let_go(timeout=0.01))

    def test_the_thread_of_the_copies_ends_its_turn_and_starts_no_other(self):
        from arx.modules import recovery
        busy, turns, stopped = threading.Event(), [], threading.Event()

        def tick(_roots, _cfg):
            turns.append(1)
            busy.set()
            recovery._go.wait(5)
            stopped.set()
            recovery._stay()
        for e in (recovery._go, recovery._wake, recovery._rush):
            self.addCleanup(e.clear)
        with mock.patch.object(recovery, "tick", tick), mock.patch.object(recovery, "_ask", [False]), \
                mock.patch.object(recovery, "_owed", []), mock.patch.object(recovery, "_ours", [0.0]), \
                mock.patch.object(recovery.os, "setpriority", side_effect=OSError):
            t = recovery.run_tick_thread(lambda: [], dict, None, every_s=0.01)
            self.assertTrue(busy.wait(5))
            self.assertTrue(recovery.let_go())
            self.assertTrue(stopped.is_set())
            t.join(5)
        self.assertEqual((t.is_alive(), turns), (False, [1]))

    def test_it_does_not_wait_forever_for_the_copies_either(self):
        from arx.modules import recovery
        for e in (recovery._go, recovery._wake, recovery._rush):
            self.addCleanup(e.clear)
        with recovery._turn:
            self.assertFalse(recovery.let_go(timeout=0.01))

    def test_the_guardian_hands_its_leave_to_goodbye(self):
        from arx.modules import guard
        with open(guard.__file__, encoding="utf-8", newline="\n") as f:
            src = f.read()
        self.assertEqual(src.count("on_leave=_goodbye"), 2)
        self.assertEqual(src.count("before_leave=_leaving"), 2)
        from arx.modules import recovery, snapkeep
        said = mock.Mock()
        with mock.patch.object(recovery, "let_go", said.copies), mock.patch.object(ransomware, "let_go", said.marks), \
                mock.patch.object(snapkeep, "let_go", said.holds):
            guard._leaving()
        self.assertEqual(said.mock_calls, [mock.call.copies(), mock.call.marks(),
                                           mock.call.holds(recovery._run, guard.LET_VERSIONS_S)])
        self.assertIn('service.goodbye("memory")', src)
        self.assertIn("_service.report_unsaid", src)


if __name__ == "__main__":
    unittest.main()

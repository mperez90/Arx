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
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import service  # noqa: E402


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

    def test_it_leaves_its_mark_and_does_what_the_stop_post_did(self):
        with mock.patch.object(service, "stopped", mock.Mock(return_value=0)) as st:
            service.goodbye("package")
        self.assertTrue(os.path.exists(service.GOODBYE))
        st.assert_called_once_with(in_guardian=True)

    def test_a_memory_restart_gives_its_last_beat(self):
        with mock.patch.object(service, "_final_beat") as fb, mock.patch.object(service, "stopped") as st:
            service.goodbye("memory")
        fb.assert_called_once_with("memory")
        st.assert_not_called()
        self.assertTrue(os.path.exists(service.GOODBYE))

    def test_from_the_guardian_it_does_not_read_the_stop_posts_environment(self):
        with mock.patch.object(service, "_memory_restart", mock.Mock(side_effect=AssertionError("env"))), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "planned")), \
                mock.patch.object(service, "_final_beat"), mock.patch.object(service, "_restart_job", lambda: True), \
                mock.patch("arx.modules.response.record"), mock.patch("arx.modules.witness.pause_info", lambda: None):
            self.assertEqual(service.stopped(in_guardian=True), 0)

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

    def test_the_guardian_hands_its_leave_to_goodbye(self):
        from arx.modules import guard
        with open(guard.__file__, encoding="utf-8", newline="\n") as f:
            src = f.read()
        self.assertEqual(src.count("on_leave=_goodbye"), 2)
        self.assertIn('service.goodbye("memory")', src)
        self.assertIn("_service.report_unsaid", src)


if __name__ == "__main__":
    unittest.main()

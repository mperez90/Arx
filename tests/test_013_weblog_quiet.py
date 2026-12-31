"""Un servidor web sin visitas es conocido antes de escribir: al pararlo, el cierre de su registro no se avisa."""
import os
import shutil
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
os.environ.setdefault("ARX_LANG", "es")

from test_0112_limred_weblog import LOG, FakeProc, _reset  # noqa: E402

from arx.modules import weblog  # noqa: E402

CG = "/system.slice/nginx.service"
NGINX = "/usr/sbin/nginx"


class TheServerNobodyVisits(unittest.TestCase):
    def setUp(self):
        _reset()
        for d in (weblog._trusted_pids, weblog._execs, weblog._starting):
            d.clear()
            self.addCleanup(d.clear)
        self.addCleanup(lambda: weblog._state.update(mode="off", marked={}, inproc=(0.0, False, []), since={}, last={},
                                                     told_sustained={}, verdicts={}, mains={}, fd=-1))
        weblog._state.update(since={}, last={}, told_sustained={})
        p = mock.patch.object(weblog, "_reuse_ttl", lambda: 5.0)
        p.start()
        self.addCleanup(p.stop)
        self.proc = FakeProc(self)
        self.t = time.time()

    def meet(self, t=0.0):
        root = self.proc.root
        return weblog.acquaint(self.t + t, root, sorted(int(x) for x in os.listdir(root)),
                               lambda pid: os.readlink(f"{root}/{pid}/exe"), lambda path: os.stat(__file__))

    def gone(self, pid):
        shutil.rmtree(os.path.join(self.proc.root, str(pid)))

    def closes(self, pid, t):
        return weblog.note_event(pid, LOG, self.t + t, self.proc.root, set(), exited=True)

    def test_its_last_close_is_its_own(self):
        self.proc.add(5000080, 0, NGINX, CG)
        self.assertEqual(self.meet(), 1)
        weblog.refresh_trusted(self.t + 30, self.proc.root)
        self.gone(5000080)
        self.assertEqual(self.closes(5000080, 31), "trusted")
        self.assertEqual(weblog._pending, [])

    def test_one_that_starts_between_two_sweeps_is_known_from_its_exec(self):
        self.proc.add(5000081, 0, NGINX, CG)
        with mock.patch.dict(weblog._state, fd=9):
            weblog.observe_exec(5000081, self.t, self.proc.root)
        weblog.refresh_trusted(self.t + 40, self.proc.root)      # el exec ya no se recuerda; el proceso sí
        self.gone(5000081)
        self.assertEqual(self.closes(5000081, 41), "trusted")
        self.assertEqual(weblog._pending, [])

    def test_an_exec_alone_does_not_say_who_it_was(self):
        self.proc.add(5000086, 0, NGINX, CG)
        self.proc.add(5000087, 0, NGINX, CG)
        with mock.patch.dict(weblog._state, fd=9):
            weblog.observe_exec(5000086, self.t, self.proc.root)
            weblog.observe_exec(5000087, self.t, self.proc.root)
            self.gone(5000086)                                        # salió antes de que nadie lo viera vivo
            weblog.refresh_trusted(self.t + 1, self.proc.root)
            self.assertEqual(list(weblog._trusted_pids), [5000087])
            weblog.observe_exec(5000088, self.t, self.proc.root)
            self.proc.add(5000089, 0, NGINX, CG)
            weblog.observe_exec(5000089, self.t, self.proc.root)
            weblog.execs_lost(self.t + 1)                        # avisos perdidos: ese número pudo cambiar de manos
            weblog.refresh_trusted(self.t + 2, self.proc.root)
        self.assertEqual(list(weblog._trusted_pids), [5000087])

    def test_what_runs_another_program_is_no_longer_it(self):
        self.proc.add(5000082, 0, NGINX, CG)
        self.meet()
        self.gone(5000082)
        self.proc.add(5000082, 33, "/usr/bin/tee", CG)
        with mock.patch.dict(weblog._state, fd=9):
            weblog.observe_exec(5000082, self.t + 1, self.proc.root)
        self.assertNotIn(5000082, weblog._trusted_pids)
        self.gone(5000082)
        self.assertEqual(self.closes(5000082, 2), "unknown")
        self.assertEqual(len(weblog._pending), 1)

    def test_a_process_that_is_not_the_server_is_told(self):
        self.proc.add(5000083, 0, NGINX, CG)
        self.proc.add(5000084, 1000, "/usr/bin/tee", "/user.slice/x.scope")
        self.proc.add(5000085, 1000, "/home/x/nginx", "/user.slice/x.scope")     # solo el nombre
        self.assertEqual(self.meet(), 1)
        self.gone(5000084)
        self.gone(5000085)
        self.assertEqual(self.closes(5000084, 1), "unknown")
        self.assertEqual(len(weblog._pending), 1)
        self.assertNotIn(5000085, weblog._trusted_pids)
        self.assertNotIn(5000085, [k[0] for k in weblog._state["verdicts"]])

    def test_the_number_alone_long_after_gives_nothing(self):
        self.proc.add(5000086, 0, NGINX, CG)
        self.meet()
        self.gone(5000086)
        weblog.refresh_trusted(self.t + 200, self.proc.root)
        self.assertEqual(self.closes(5000086, 201), "unknown")
        self.assertEqual(len(weblog._pending), 1)

    def test_the_master_stays_among_many_workers(self):
        self.proc.add(5000090, 0, NGINX, CG)
        with mock.patch.object(weblog, "TRUSTED_MAX", 3):
            for pid in range(5000091, 5000097):
                self.proc.add(pid, 0, NGINX, CG, ppid=5000090)
            self.meet()
            self.assertEqual(len(weblog._trusted_pids), 3)
            self.assertIn(5000090, weblog._trusted_pids)

    def test_without_a_watched_log_nobody_is_looked_at(self):
        weblog._state["marked"] = {}
        self.assertEqual(weblog.acquaint(self.t, self.proc.root, [1], mock.Mock(side_effect=AssertionError)), 0)

    def test_the_main_process_of_a_restarted_unit_is_asked_again(self):
        self.proc.add(70, 0, NGINX, CG)
        self.proc.add(71, 0, NGINX, CG)
        ask = mock.Mock(side_effect=[70, 71])
        now = time.monotonic()
        self.assertEqual(weblog._unit_main(CG, ask, now, self.proc.root), 70)
        self.assertEqual(weblog._unit_main(CG, ask, now + 1, self.proc.root), 70)
        self.gone(70)
        self.assertEqual(weblog._unit_main(CG, ask, now + 2, self.proc.root), 71)


if __name__ == "__main__":
    unittest.main()

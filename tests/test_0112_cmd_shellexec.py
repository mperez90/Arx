"""0.1.2: una orden que llega y `sh -c «un comando»`. bash (y dash en algunas distribuciones) se convierte en ese comando
en el mismo proceso, y una orden corta termina enseguida: cuando se atiende el aviso de netlink, /proc ya puede decir el
comando (o nada). El exec de la shell lo apunta el aviso de fanotify, que el núcleo encola antes que el de netlink;
c2_command lo atribuye a la shell siempre."""
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import born, execfanwatch, flowwatch  # noqa: E402

NOW = 1_765_400_000.0
C2 = "45.9.148.99"


class ShellBecomesItsCommand(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for table in (flowwatch._cmd, flowwatch._execs_seen, flowwatch._shell_noted):
            table.clear()
            self.addCleanup(table.clear)
        flowwatch._cmd_budget.update(t=0.0, n=0, by={})
        flowwatch._cmd_socks.update(at=-1e9, socks=None)
        flowwatch._cmd_fds.update(t=0.0, pids={})
        for name, value in (("_foreign_program", lambda pid, exe, proc="/proc": True), ("_sealed_at", lambda: None),
                            ("_unpackaged_path", lambda path, packaged=None: True), ("_skip", lambda d, p: False),
                            ("_unit_name", lambda pid, proc="/proc": None)):
            p = mock.patch.object(flowwatch, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.calls = []
        self.shell = [None]
        p = mock.patch.object(execfanwatch, "shell_exec",
                              lambda pid, start=None, wait=0.2, since=None: self.calls.append(pid) or self.shell[0])
        p.start()
        self.addCleanup(p.stop)

    def _proc(self, pid, ppid, exe, sockets=()):
        d = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(d, "fd"), exist_ok=True)
        link = os.path.join(d, "exe")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(exe, link)
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S {ppid} {pid} {pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
        for i, ino in enumerate(sockets):
            os.symlink(f"socket:[{ino}]", os.path.join(d, "fd", str(10 + i)))

    def _socks(self, recv=300):
        return [{"inode": 777, "uid": 1001, "dst": C2, "dport": 443, "sport": 50000, "cookie": 9, "mark": None,
                 "last_data_recv": recv, "last_data_sent": 4000}]

    def _note(self, pid):
        flowwatch._cmd_budget.update(t=0.0, n=0, by={})
        return flowwatch.note_exec(pid, proc=self.root, now=NOW, socks=self._socks())

    def _count(self):
        return [(e["n"], e["shells"]) for e in flowwatch._cmd.values()]

    def test_the_shell_that_already_became_its_command_is_still_the_shell(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self._proc(3000, 2999, "/usr/bin/id")             # cuando se atiende el aviso de la shell, ya es el comando
        self.assertIsNone(self._note(3000))               # primer aviso: un exec más, nada que decir
        self.shell[0] = ("dash", 2999, 1001)
        hit = self._note(3000)                            # el siguiente exec del mismo proceso: su aviso dice dash
        self.assertEqual((hit["shell"], hit["dst"], hit["owner"]), ("dash", C2, 2999))
        self.assertEqual(self._count(), [(1, ["dash"])])

    def test_a_shell_that_already_finished_is_found_by_its_parent(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self.shell[0] = ("dash", 2999, 1001)
        hit = self._note(3000)                            # ya no está en /proc cuando se atiende su propio aviso
        self.assertEqual((hit["shell"], hit["owner"]), ("dash", 2999))
        self.shell[0] = None                              # su hijo (el comando), también terminado: no era una shell
        self.assertIsNone(self._note(3001))
        self.assertEqual(self.calls, [3000, 3001])
        self.assertIsNone(self._note(3000))               # otro aviso del mismo proceso: ya contado
        self.assertEqual(self._count(), [(1, ["dash"])])

    def test_a_shell_that_finishes_while_it_is_being_looked_at_still_counts(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self._proc(3000, 2999, "/usr/bin/dash")
        real_stat = os.stat

        def gone(path, *a, **k):                          # /proc dijo dash y, al momento, ya no está
            if path == os.path.join(self.root, "3000"):
                shutil.rmtree(path)
                raise FileNotFoundError(path)
            return real_stat(path, *a, **k)
        self.shell[0] = ("dash", 2999, 1001)
        with mock.patch.object(flowwatch.os, "stat", gone):
            hit = self._note(3000)
        self.assertEqual((hit["shell"], hit["owner"]), ("dash", 2999))
        self.assertEqual(self._count(), [(1, ["dash"])])

    def test_with_the_budget_of_this_second_spent_the_reader_is_not_asked(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self.shell[0] = ("dash", 2999, 1001)
        flowwatch._cmd_budget.update(t=time.monotonic(), n=flowwatch.CMD_CHECKS_TOTAL_S, by={})
        self.assertIsNone(flowwatch.note_exec(3000, proc=self.root, now=NOW, socks=self._socks()))
        self.assertEqual(self.calls, [])

    def test_the_question_is_about_what_was_queued_before_this_notice(self):
        seen = []
        with mock.patch.object(execfanwatch, "shell_exec",
                               lambda pid, start=None, wait=0.2, since=None: seen.append(since)):
            t0 = time.monotonic()
            self._note(3000)
        self.assertEqual(len(seen), 1)
        self.assertGreaterEqual(seen[0], t0)
        self.assertLessEqual(seen[0], time.monotonic())

    def test_without_its_parent_on_record_the_fork_notice_says_it(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self.shell[0] = ("sh", None, 1001)
        with mock.patch.object(born, "parent_of", lambda pid: 2999 if pid == 3000 else None):
            self.assertEqual(self._note(3000)["shell"], "sh")

    def test_seen_as_a_shell_once_it_is_not_counted_twice(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self._proc(3000, 2999, "/usr/bin/dash")
        self.assertEqual(self._note(3000)["shell"], "dash")
        self._proc(3000, 2999, "/usr/bin/id")             # su exec siguiente: la misma orden
        self.shell[0] = ("dash", 2999, 1001)
        self.assertIsNone(self._note(3000))
        self.assertEqual(self.calls, [])                  # ni se pregunta
        self.assertEqual(self._count(), [(1, ["dash"])])

    def test_a_program_that_only_execs_another_one_is_not_a_command(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self._proc(3000, 2999, "/usr/bin/env")
        self.assertIsNone(self._note(3000))
        self._proc(3000, 2999, "/usr/bin/printf")
        self.assertIsNone(self._note(3000))               # su aviso no fue el de una shell
        self.assertEqual(self.calls, [3000])
        self.assertEqual(self._count(), [])

    def test_a_single_exec_never_asks(self):
        self._proc(2999, 1, "/opt/x/client", sockets=(777,))
        self._proc(3000, 2999, "/usr/bin/id")
        self.assertIsNone(self._note(3000))
        self.assertEqual(self.calls, [])


class ExecNotices(unittest.TestCase):
    """El lector de fanotify apunta el exec de una shell en cualquier proceso, y se puede esperar a que lo haya leído."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        execfanwatch._shells.clear()
        self.addCleanup(execfanwatch._shells.clear)
        saved = dict(execfanwatch._state)
        self.addCleanup(lambda: (execfanwatch._state.clear(), execfanwatch._state.update(saved)))
        self.paths = {}   # lo que el núcleo daría en /proc/self/fd (en Linux se lee de verdad)
        if not os.path.isdir("/proc/self/fd"):
            p = mock.patch.object(execfanwatch, "_fd_path", lambda efd: self.paths.get(efd))
            p.start()
            self.addCleanup(p.stop)

    def _fd(self, name):
        path = os.path.join(self.d, name)
        open(path, "w").close()
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.paths[fd] = path
        return fd

    def test_the_notice_says_which_program_whatever_proc_says_later(self):
        stat = {4242: (1, 500), 4243: (1, 501)}
        with mock.patch.object(execfanwatch, "_stat", stat.get), mock.patch.object(execfanwatch, "_uid", lambda p: 0):
            execfanwatch._note_shell(self._fd("dash"), 4242)
            execfanwatch._note_shell(self._fd("sleep"), 4243)
        self.assertEqual(set(execfanwatch._shells), {4242})
        self.assertEqual(execfanwatch._shells[4242][1], "dash")
        execfanwatch._state.update(running=True, fd=-1)
        self.assertEqual(execfanwatch.shell_exec(4242, wait=0)[0], "dash")
        self.assertIsNone(execfanwatch.shell_exec(4243, wait=0))
        with mock.patch.object(execfanwatch, "_shells", {4242: (time.monotonic(), "dash", 77, None, 0)}):
            self.assertIsNone(execfanwatch.shell_exec(4242, start=78, wait=0))   # otro proceso con ese pid
        execfanwatch._state["running"] = False
        self.assertIsNone(execfanwatch.shell_exec(4242, wait=0))

    def test_without_its_start_a_shell_is_not_noted_and_a_start_must_match(self):
        with mock.patch.object(execfanwatch, "_stat", lambda pid: None):
            execfanwatch._note_shell(self._fd("dash"), 4242)        # ya no estaba en /proc al leer su aviso
        self.assertEqual(execfanwatch._shells, {})
        execfanwatch._state.update(running=True, fd=-1)
        with mock.patch.object(execfanwatch, "_shells", {4242: (time.monotonic(), "dash", None, 1, 0)}):
            self.assertIsNone(execfanwatch.shell_exec(4242, start=78, wait=0))   # un registro sin inicio no casa
        with mock.patch.object(execfanwatch, "_shells", {4242: (time.monotonic(), "dash", 78, 1, 0)}):
            self.assertEqual(execfanwatch.shell_exec(4242, start=78, wait=0)[0], "dash")

    def test_the_reader_wakes_whoever_waits_when_it_finishes_a_batch(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        self.addCleanup(os.close, r)
        execfanwatch._state.update(running=True, fd=r, busy=True)
        done = []

        def reader():
            time.sleep(0.05)
            execfanwatch._state["busy"] = False
            with execfanwatch._progress:
                done.append(time.monotonic())
                execfanwatch._progress.notify_all()
        t = threading.Thread(target=reader)
        t.start()
        with mock.patch.object(execfanwatch, "PROGRESS_WAIT_S", 5.0):   # sin el aviso, esperaría 5 s
            t0 = time.monotonic()
            self.assertTrue(execfanwatch.caught_up(10.0))
        t.join()
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertGreaterEqual(time.monotonic(), done[0])

    def test_it_waits_until_what_was_queued_has_been_read(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        self.addCleanup(os.close, r)
        execfanwatch._state.update(running=True, fd=r, busy=False)
        os.write(w, b"x")                                 # un aviso en la cola, aún sin leer

        def reader():
            time.sleep(0.05)
            execfanwatch._state["busy"] = True
            os.read(r, 1)
            time.sleep(0.05)                              # apuntando la tanda
            execfanwatch._state["busy"] = False
        t = threading.Thread(target=reader)
        t0 = time.monotonic()
        t.start()
        self.assertTrue(execfanwatch.caught_up(2.0))
        self.assertGreaterEqual(time.monotonic() - t0, 0.09)
        t.join()
        self.assertTrue(execfanwatch.caught_up(0))
        execfanwatch._state["busy"] = True                # un lector colgado: no se espera para siempre
        self.assertFalse(execfanwatch.caught_up(0.05))

    def test_a_read_that_emptied_the_queue_after_the_notice_is_enough(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        self.addCleanup(os.close, r)
        os.write(w, b"x")                                 # siguen llegando avisos y el lector está con una tanda
        t = time.monotonic()
        execfanwatch._state.update(running=True, fd=r, busy=True, drained_at=t)
        self.assertTrue(execfanwatch.caught_up(0, since=t))          # la lectura que empezó después vació la cola
        self.assertTrue(execfanwatch.caught_up(0, since=t - 1.0))
        self.assertFalse(execfanwatch.caught_up(0.02, since=t + 1.0))

    def test_a_reader_that_does_not_catch_up_is_not_waited_for_again_at_once(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        self.addCleanup(os.close, r)
        os.write(w, b"x")
        execfanwatch._state.update(running=True, fd=r, busy=True, drained_at=-1.0, behind_until=0.0, behind=0)
        t0 = time.monotonic()
        self.assertIsNone(execfanwatch.shell_exec(4242, wait=0.05, since=t0))
        self.assertGreaterEqual(time.monotonic() - t0, 0.05)
        self.assertEqual(execfanwatch._state["behind"], 1)
        t1 = time.monotonic()
        self.assertIsNone(execfanwatch.shell_exec(4243, wait=0.5, since=t1))   # durante BEHIND_S: sin esperar
        self.assertLess(time.monotonic() - t1, 0.25)
        self.assertEqual(execfanwatch._state["behind"], 1)
        execfanwatch._shells[4244] = (time.monotonic(), "bash", None, 1, 0)
        self.assertEqual(execfanwatch.shell_exec(4244, wait=0.5, since=t1)[0], "bash")   # lo ya apuntado, al momento

    def test_what_is_already_on_record_does_not_wait(self):
        execfanwatch._state.update(running=True, fd=-1, busy=True)
        execfanwatch._shells[4242] = (time.monotonic(), "dash", None, 1, 0)
        with mock.patch.object(execfanwatch, "caught_up", side_effect=AssertionError("no debía esperar")):
            self.assertEqual(execfanwatch.shell_exec(4242)[0], "dash")


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · Para qué abre un fichero quien espera la respuesta del gate: por la llamada del hilo que espera y, si no lo dice,
por el descriptor nuevo que obtuvo; sin seguir ninguno, con plazo, y diciendo cuándo no se sabe.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import fusefence, gate, opener, opwrites  # noqa: E402

AT_GATE = "[<0>] fanotify_handle_event+0x1f0/0x3a0\n[<0>] fsnotify+0x2c0/0x5b0\n"
ELSEWHERE = "[<0>] do_epoll_wait+0x5e0/0x6d0\n"
READ, WRITE, REPLACE = 0o0, 0o1, 0o1101
PID = 4242


class _Proc(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.proc = os.path.join(self.d, "proc")
        for name in ("task", "fd", "fdinfo"):
            os.makedirs(os.path.join(self.proc, str(PID), name))
        for name in ("fd", "fdinfo"):
            os.makedirs(os.path.join(self.proc, "self", name))

    def put(self, text, *parts):
        p = os.path.join(self.proc, *map(str, parts))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def thread(self, tid, call, stack=AT_GATE, wchan=None):
        self.put(call if isinstance(call, str) else " ".join(["257", "0xffffff9c", "0x1000", hex(call)] + ["0x0"] * 5),
                 PID, "task", tid, "syscall")
        for name, text in (("stack", stack), ("wchan", wchan)):
            if text is not None:
                self.put(text, PID, "task", tid, name)

    def descriptor(self, n, path, flags=READ, mnt=29, ino=77, who=PID):
        os.symlink(path, os.path.join(self.proc, str(who), "fd", str(n)))
        self.put(f"pos:\t0\nflags:\t0{flags:o}\nmnt_id:\t{mnt}\n" + (f"ino:\t{ino}\n" if ino else ""), who, "fdinfo", n)


class TheCallThatWaits(_Proc):
    def intent(self, settle_s=0.004):
        return gate.open_intent(PID, self.proc, "x86_64", settle_s)

    def test_only_the_thread_that_waits_for_the_gate_counts(self):
        self.thread(4242, READ, ELSEWHERE)               # en otra apertura, que no espera al gate
        self.thread(4243, WRITE)
        self.assertEqual(self.intent(), "write")
        self.thread(4242, WRITE, ELSEWHERE)
        self.thread(4243, READ)
        self.assertEqual(self.intent(), "read")
        self.thread(4243, "257 0x3 0x1000 0x0 0x0 0x0 0x0 0x7f 0x7f", ELSEWHERE)
        self.assertEqual(self.intent(), "unknown")       # nadie espera

    def test_several_that_wait(self):
        self.thread(4242, READ)
        self.thread(4243, READ)
        self.assertEqual(self.intent(), "read")
        self.thread(4244, WRITE)
        self.assertEqual(self.intent(), "unknown")

    def test_a_call_that_does_not_say(self):
        for call in ("437 0xffffff9c 0x1000 0x2000 0x18 0x0 0x0 0x7f 0x7f", "-1 0x7f 0x7f"):
            self.thread(4242, call)
            self.assertEqual(self.intent(), "unknown", call)
            self.assertIsNone(opwrites.open_mode(PID, self.proc, calls=opwrites._OPEN_CALLS["x86_64"]), call)
            self.thread(4243, WRITE)                 # y otro que sí lo dice: no se sabe de cuál es la apertura
            self.assertIsNone(opwrites.open_mode(PID, self.proc, calls=opwrites._OPEN_CALLS["x86_64"]), call)
            shutil.rmtree(os.path.join(self.proc, str(PID), "task", "4243"))

    def test_one_still_running_may_be_the_one(self):
        for waits, runs in ((4243, 4242), (4242, 4243)):         # se mire antes el uno o el otro
            self.thread(waits, READ)
            self.thread(runs, "running\n", "")
            t = time.monotonic()
            self.assertEqual(self.intent(), "unknown")
            self.assertLess(time.monotonic() - t, 0.5)
        real, seen = opener.syscall, []

        def soon(path):
            seen.append(path)
            return opener.RUNNING if len(seen) < 3 else real(path)
        self.thread(4243, "0 0x3 0x1000 0x10 0x0 0x0 0x0 0x7f 0x7f", ELSEWHERE)
        with mock.patch.object(opener, "syscall", soon):
            self.assertEqual(self.intent(settle_s=30.0), "read")

    def test_where_it_sleeps(self):
        for stack, wchan, want in ((None, "fanotify_handle_event", "write"), (None, "fanotify_get_response", "write"),
                                   (None, "0", "unknown"), (None, None, "unknown"), ("", "fanotify_handle_event", "write"),
                                   ("[<0>] fanotify_read+0x1/0x2\n", None, "unknown")):
            shutil.rmtree(os.path.join(self.proc, str(PID), "task"))
            self.thread(4242, WRITE, stack, wchan)
            self.assertEqual(self.intent(), want, (stack, wchan))

    def test_the_others_have_to_be_known_too(self):
        """El hilo que atiende io_uring duerme sin llamada; de uno que no dice dónde duerme no se sabe si espera al gate."""
        for tid, call, stack, wchan, want in ((4243, "-1 0x7f 0x7f", ELSEWHERE, None, "write"),
                                              (4243, READ, None, "0", "unknown"), (4243, READ, None, None, "unknown")):
            shutil.rmtree(os.path.join(self.proc, str(PID), "task"))
            self.thread(4242, WRITE)
            self.thread(tid, call, stack, wchan)
            self.assertEqual(self.intent(), want, (call, wchan))

    def test_with_a_limit(self):
        self.thread(4242, WRITE)
        with mock.patch.object(opener.time, "monotonic", mock.Mock(side_effect=[0.0] + [9.0] * 9)):
            self.assertIsNone(opener.waiting(PID, self.proc))
        self.assertIsNone(opener.waiting(PID + 1, self.proc))        # ya no está


class TheDescriptorItGot(_Proc):
    PLACE = ("/srv/a/x.docx", "29", "77")

    def all(self):
        return opener.numbers(PID, self.proc)

    def on(self, **kw):
        return opener.modes(PID, self.PLACE, self.all(), self.proc, **kw)

    def got(self, before, stopped=True, wait_s=0.05):
        return opener.got(PID, self.PLACE, before, lambda pid: stopped, self.proc, wait_s)

    def task(self, tid, state, stack=ELSEWHERE):
        self.put(f"{tid} (x) y) {state} 1 1", PID, "task", tid, "stat")
        self.put(stack, PID, "task", tid, "stack")

    def test_the_same_file_by_its_path_its_mount_and_its_inode(self):
        self.descriptor(3, "/srv/a/x.docx", READ)
        self.descriptor(4, "/srv/a/x.docx", 0o100002)
        self.descriptor(5, "/srv/a/x.docx", WRITE, mnt=30)
        self.descriptor(6, "/srv/a/x.docx", WRITE, ino=78)
        self.descriptor(7, "/srv/a/y.docx", WRITE)
        self.descriptor(8, "/srv/a/x.docx", 0o2000, ino=None)          # un núcleo que no da el inodo
        self.descriptor(9, "/srv/a/x.docx", 0o3)
        self.assertEqual(self.on(), {"3": "read", "4": "write", "8": "write", "9": "write"})
        self.assertEqual(self.all(), set("3456789"))
        self.assertEqual(opener.modes(PID, None, self.all(), self.proc), {})
        self.assertIsNone(opener.numbers(PID + 1, self.proc))

    def test_none_is_followed(self):
        """De lo que tiene abierto solo se leen el texto del enlace y su fdinfo: a dónde lleva no se pregunta."""
        self.descriptor(3, "/srv/a/x.docx", WRITE)
        self.descriptor(4, "/mnt/other/file", WRITE)
        real, opened = open, []

        def noted(path, *a, **kw):
            opened.append(os.path.relpath(str(path), self.proc))
            return real(path, *a, **kw)
        with mock.patch("builtins.open", noted), mock.patch.object(os, "stat", side_effect=AssertionError), \
                mock.patch.object(os, "open", side_effect=AssertionError):
            self.assertEqual(self.got(set()), "write")
        self.assertEqual({p for p in opened if "/fd" in p}, {f"{PID}/fdinfo/3"})

    def test_the_new_one_says_it(self):
        self.descriptor(3, "/srv/a/x.docx", READ)
        before = self.all()
        self.assertEqual(self.got(before), "unknown")                  # el que ya tenía no dice nada de esta apertura
        self.descriptor(4, "/srv/a/x.docx", READ)
        self.assertEqual(self.got(before), "read")
        self.descriptor(5, "/srv/a/x.docx", WRITE)
        self.assertEqual(self.got(before), "write")
        self.assertEqual(self.got(None), "unknown")

    def test_what_it_had_with_every_other_thread_stopped(self):
        self.descriptor(3, "/srv/a/x.docx", READ)
        self.descriptor(4, "/srv/a/y.docx", READ)
        for state, stack, want in (("T", ELSEWHERE, {"3", "4"}), ("t", ELSEWHERE, {"3", "4"}), ("D", AT_GATE, {"3", "4"}),
                                   ("S", ELSEWHERE, {"3"}), ("R", "", {"3"})):
            self.task(4242, "T")
            self.task(4243, state, stack)
            with mock.patch.object(opener, "QUIET_S", 0.0):
                self.assertEqual(opener.already(PID, self.PLACE, self.proc), want, (state, stack))
        self.assertIsNone(opener.already(PID + 1, self.PLACE, self.proc))
        with mock.patch.object(opener, "modes", lambda *a: None):
            self.assertIsNone(opener.already(PID, self.PLACE, self.proc))

    def test_it_waits_for_them_to_stop_only_a_moment(self):
        self.task(4243, "R", "")
        with mock.patch.object(opener.time, "sleep", lambda s: self.task(4243, "T")):
            self.assertTrue(opener.quiet(PID, self.proc, 30.0))
        self.task(4243, "R", "")
        t = time.monotonic()
        self.assertFalse(opener.quiet(PID, self.proc, 0.01))
        self.assertLess(time.monotonic() - t, 5.0)
        self.assertFalse(opener.quiet(PID + 1, self.proc))

    def test_it_waits_for_it_only_while_it_can_come(self):
        looks = []

        def comes(pid):
            looks.append(pid)
            if len(looks) == 3:
                self.descriptor(4, "/srv/a/x.docx", WRITE)
            return False
        self.assertEqual(opener.got(PID, self.PLACE, set(), comes, self.proc, 30.0), "write")
        self.assertEqual(len(looks), 3)
        os.unlink(os.path.join(self.proc, str(PID), "fd", "4"))
        t = time.monotonic()
        self.assertEqual(self.got(set(), stopped=True, wait_s=30.0), "unknown")   # parado y sin él: no va a venir
        self.assertEqual(self.got(set(), stopped=False, wait_s=0.02), "unknown")
        self.assertLess(time.monotonic() - t, 5.0)

    def test_with_a_limit_that_grows_with_how_many_it_can_have(self):
        self.descriptor(3, "/srv/a/x.docx", READ)
        self.assertIsNone(opener.numbers(PID, self.proc, 0.0))
        self.assertIsNone(self.on(until=0.0))
        for size, want in ((256, 0.1), (65536, 65536 * 5e-6), (1 << 20, 0.5), ("x", 0.1)):
            self.put(f"Name:\tx\nFDSize:\t{size}\n", PID, "status")
            with mock.patch.object(opener.time, "monotonic", lambda: 100.0):
                self.assertAlmostEqual(opener._until(PID, self.proc), 100.0 + want)
                self.assertEqual(opener._until(PID, self.proc, 100.01), 100.01)
        t = time.monotonic()
        for name in ("numbers", "modes"):
            with mock.patch.object(opener, name, lambda *a: None):
                self.assertEqual(self.got(set(), stopped=False, wait_s=30.0), "unknown", name)
        self.assertLess(time.monotonic() - t, 5.0)

    def test_everything_within_what_a_decision_can_take(self):
        """El mismo final para lo de antes y lo de después, por debajo de lo que el vigía del gate deja a una decisión."""
        ends = []
        with mock.patch.object(opener, "_until", lambda pid, proc, until=None: ends.append(until) or 1 << 60), \
                mock.patch.object(opener, "quiet", lambda *a: False):
            opener.already(PID, self.PLACE, self.proc, 7.0)
            opener.got(PID, self.PLACE, set(), lambda pid: True, self.proc, until=7.0)
        self.assertEqual(ends, [7.0] * 4)
        self.assertLess(opener.THREADS_S + opener.ALL_S + opener.QUIET_S + opener.GOT_S, gate.STALL_S)

    def test_the_one_of_the_event(self):
        self.descriptor(9, "/srv/a/x.docx", READ, who="self")
        self.assertEqual(opener.place(9, self.proc), self.PLACE)
        self.descriptor(10, "/srv/a/x.docx", READ, ino=None, who="self")
        self.assertEqual(opener.place(10, self.proc), ("/srv/a/x.docx", "29", None))
        self.assertIsNone(opener.place(11, self.proc))


class IsItOneOfTheseFiles(unittest.TestCase):
    """fusefence.is_one_of: sin preguntar a un sistema de ficheros en red o FUSE en el que ninguno de ellos está."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.file = os.path.join(self.d, "dpkg")
        with open(self.file, "w") as f:
            f.write("x")
        st = os.stat(self.file)
        self.ids = {(st.st_dev, st.st_ino)}
        self.asked = []

    def look(self, mount, path=None, opens=True):
        def stat(fd):
            self.asked.append(fd)
            return real(fd)
        real, fd = os.fstat, os.open(self.file, os.O_RDONLY)
        if not opens:
            os.close(fd)
        with mock.patch.object(os, "O_PATH", 0o10000000, create=True), \
                mock.patch.object(fusefence, "safe_open", lambda p, flags: fd if opens else None), \
                mock.patch.object(fusefence, "mount_of_fd", lambda f, pid=None: self.whose.append(pid) or mount), \
                mock.patch.object(fusefence.os, "fstat", stat):
            self.whose = []
            return fusefence.is_one_of(path or self.file, self.ids)

    def test_only_where_one_of_them_is(self):
        dev = next(iter(self.ids))[0]
        for fstype, there, want in (("ext4", dev, True), ("btrfs", dev + 1, True), ("nfs4", dev, True),
                                    ("nfs4", dev + 1, False), ("fuse.sshfs", dev + 1, False)):
            self.asked.clear()
            self.assertIs(self.look({"fstype": fstype, "dev": there}), want, (fstype, there == dev))
            self.assertEqual(bool(self.asked), want)
        self.assertTrue(self.look(None))
        self.assertFalse(self.look(None, opens=False))
        self.ids = {(dev, 1)}
        self.assertFalse(self.look(None))

    def test_the_mount_is_that_of_whoever_runs_it(self):
        self.look(None, "/proc/4242/exe")
        self.assertEqual(self.whose, [4242])
        self.look(None, "/proc/self/exe")
        self.assertEqual(self.whose, [None])


class WhenItIsNotKnown(unittest.TestCase):
    """El gate, con lo que no se llega a saber: el proceso sigue parado, como si fuera para escribir, y se dice."""

    def bait(self, intent, births=(5, 5, 5), kernel=False, sizes=(100, 100)):
        g = gate.Gate.__new__(gate.Gate)
        g.queue, g.counts, g.written = [], __import__("collections").Counter(), __import__("threading").Event()
        g.pending_since, order = 0.0, []
        g._respond = lambda efd, allow: order.append(allow)
        g._halt = lambda pid: order.append("halt") or True
        g._unhalt = lambda pid: order.append("unhalt")
        births, sizes = iter(births), list(sizes)
        with mock.patch.object(gate, "open_intent", lambda pid: "unknown"), \
                mock.patch.object(gate, "who", lambda pid: {"kind": "service", "cgroup": "system.slice/x.service"}), \
                mock.patch.object(gate, "_bait_tampered", lambda efd, pid: None), \
                mock.patch.object(gate, "_kernel_thread", lambda pid: kernel), \
                mock.patch.object(gate, "_size", lambda efd: sizes.pop(0)), \
                mock.patch.object(gate, "_fd_path", lambda efd: "/srv/a/x.docx"), \
                mock.patch.object(gate, "_start_of", lambda pid: next(births)), \
                mock.patch.object(opener, "place", lambda fd: ("/srv/a/x.docx", "1", "2")), \
                mock.patch.object(opener, "already", lambda pid, what, until: order.append("before") or set()), \
                mock.patch.object(gate, "fd_intent", lambda pid, what, before, until: order.append((what, before)) or intent):
            g.handle_canary(3, PID)
        return g.queue[-1], order

    def test_it_stays_stopped(self):
        rec, order = self.bait("unknown")
        self.assertEqual((rec["intent"], rec["how"], rec["stopped"]), ("write", "unsure", True))
        self.assertEqual(order, ["halt", "before", True, (("/srv/a/x.docx", "1", "2"), set())])

    def test_what_is_known(self):
        rec, order = self.bait("write")
        self.assertEqual((rec["intent"], rec["how"], rec["stopped"]), ("write", "fdinfo", True))
        rec, order = self.bait("read")
        self.assertEqual((rec["intent"], rec["how"], rec["stopped"], order[-1]), ("read", "fdinfo", False, "unhalt"))

    def test_one_emptied_as_it_was_opened(self):
        rec, order = self.bait("read", sizes=(100, 0))
        self.assertEqual((rec["intent"], rec["how"], rec["stopped"]), ("write", "fdinfo", True))

    def test_a_thread_of_the_kernel_is_not_stopped(self):
        """El servidor NFS o SMB del núcleo: no se puede parar, ni tiene descriptores que mirar."""
        rec, order = self.bait("unknown", kernel=True)
        self.assertEqual((rec["intent"], rec["stopped"], order), ("unknown", False, [True]))

    def test_which_ones_are_of_the_kernel(self):
        for flags, want in ((0x00208040, True), (0x00400100, False)):
            with mock.patch("builtins.open", mock.mock_open(read_data=f"9 (nfsd) S 2 0 0 0 -1 {flags} 0 0 0")):
                self.assertIs(gate._kernel_thread(9), want)
        self.assertFalse(gate._kernel_thread(1 << 30))

    def test_one_that_ended(self):
        rec, order = self.bait("unknown", births=(5, None, None))
        self.assertEqual((rec["intent"], rec["stopped"], order[-1]), ("unknown", False, "unhalt"))

    def test_the_alert_says_it(self):
        e = {"action": "bait", "intent": "write", "how": "unsure", "pid": PID, "exe": "/opt/x", "path": "/srv/a/x.docx",
             "stopped": True, "start": 5, "who": {"unit": "x.service"}}
        self.addCleanup(__import__("arx.modules.ransomware", fromlist=["x"])._baited.clear)
        with mock.patch.object(gate, "_release_if_known", lambda e: False):
            f, = gate.findings([e])
            self.assertEqual((f["kind"], f["sev"]), ("ransomware", "crit"))
            self.assertIn("no pudo ver a tiempo", f["detail"])
            self.assertNotIn("no pudo ver a tiempo", gate.findings([{**e, "how": "fdinfo"}])[0]["detail"])
        with mock.patch.object(gate, "_release_if_known", lambda e: True):
            self.assertEqual(gate.findings([e]), [])                       # un escritor que la base conoce, sigue
            self.assertEqual(len(gate.findings([{**e, "how": "syscall"}])), 1)


if __name__ == "__main__":
    unittest.main()

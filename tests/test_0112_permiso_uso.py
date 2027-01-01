"""El uso del permiso de quitar Arx o bajarlo de versión (0.1.2): lo anota y lo avisa el gate, con quién preguntó, cuando
pregunta un gestor de paquetes, el guardián o el propio proceso.

Con el gate de mentira de _cuentas_fake y procesos fingidos.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cuentas_fake import CLI, GUARD, _Gate  # noqa: E402
import _fakeproc  # noqa: E402

from arx import obstime  # noqa: E402
from arx.modules import selfprotect, upgrade_permit as up  # noqa: E402

DPKG = ("/usr/bin/dpkg", 900)


@_fakeproc.isolated
class WhoUsesThePermit(_Gate):
    def setUp(self):
        super().setUp()
        self.start()
        self.k.permits["remove"] = {"what": "remove", "to": None, "by": "mperez", "until": time.time() + 600,
                                    "used_at": None, "gate": True}
        self.said, self.kept = [], []
        for p in (mock.patch.object(up, "_record", lambda kind, sev, detail, **e: self.kept.append(kind)),
                  mock.patch.object(up, "_say", lambda text, background: self.said.append(text))):
            p.start()
            self.addCleanup(p.stop)

    def permit(self):
        return self.k.permits["remove"]

    def of(self, action):
        return [e for e in self.k.events if e["action"] == action]

    def asked_by(self, manager):
        return mock.patch.object(up, "asking_manager", lambda pid: manager)

    def test_the_package_uses_it(self):
        with self.asked_by(DPKG):
            self.assertTrue(up._check("remove", None, None, ask=self.ask)[0])
            self.assertTrue(up._check("remove", None, None, ask=self.ask)[0])
        self.assertIsNotNone(self.permit()["used_at"])
        self.assertEqual(self.kept, ["upgrade_permit_used"], "una vez")
        self.assertEqual(len(self.said), 1)
        ev, = self.of("self_permit_used")
        self.assertEqual((ev["account"], ev["what"], ev["peer"], ev["via"], ev["via_pid"]),
                         ("mperez", "remove", CLI, "/usr/bin/dpkg", 900))
        f, = selfprotect.findings([ev])
        self.assertEqual((f["sev"], f["kind"]), ("high", "self_permit"))
        self.assertIn("/usr/bin/dpkg", f["detail"])
        self.assertIn("mperez", f["detail"])

    def test_a_look_by_hand_does_not(self):
        with self.asked_by(None):
            for _ in range(3):
                self.assertTrue(up._check("remove", None, None, ask=self.ask)[0], "el permiso está")
        self.assertIsNone(self.permit()["used_at"])
        self.assertEqual((self.kept, self.said, self.of("self_permit_used")), ([], [], []))
        ev, = self.of("self_permit_asked")
        f, = selfprotect.findings([ev])
        self.assertEqual((f["sev"], f["kind"]), ("info", "self_permit"))
        with self.asked_by(DPKG):                                   # y después, el paquete: se anota y se dice
            up._check("remove", None, None, ask=self.ask)
        self.assertEqual((self.kept, len(self.said), len(self.of("self_permit_used"))),
                         (["upgrade_permit_used"], 1, 1))

    def test_the_guardian_and_the_process_itself_use_it(self):
        for pid in (GUARD, os.getpid()):
            self.permit()["used_at"] = None
            with self.asked_by(None):
                r = self.k._permit_check("remove", None, pid)
            self.assertTrue(r["permit"]["counted"], pid)
            self.assertIsNotNone(self.permit()["used_at"], pid)
            self.assertEqual(self.of("self_permit_used")[-1]["via"], "arx")
        self.assertIn("Arx", selfprotect.findings(self.of("self_permit_used"))[0]["detail"])

    def test_the_first_answer_still_says_unused(self):
        with self.asked_by(DPKG):
            first = self.ask({"op": "permit_check", "what": "remove"})["permit"]
            second = self.ask({"op": "permit_check", "what": "remove"})["permit"]
        self.assertEqual((first["used_at"], first["counted"]), (None, True))
        self.assertIsNotNone(second["used_at"])
        self.assertEqual(second["used_by"]["via"], "/usr/bin/dpkg")

    def test_without_a_permit_there_is_nothing_to_use(self):
        self.k.permits.clear()
        with self.asked_by(DPKG):
            self.assertIsNone(self.ask({"op": "permit_check", "what": "remove"})["permit"])
        self.assertEqual(self.of("self_permit_used"), [])


@_fakeproc.isolated
class TheWindowOfARemoval(_Gate):
    """The window a package script needs goes with the permit and its package manager, not with the session that asked."""
    BORN = 777

    def setUp(self):
        super().setUp()
        self.start()
        self.k.permits["remove"] = {"what": "remove", "to": None, "by": "mperez", "until": time.time() + 600,
                                    "used_at": None, "gate": True, "plazo": obstime.stamp(600, persist=False)}
        self.alive = {900: self.BORN}
        real_stat, real_start = selfprotect._stat, selfprotect._start_time
        for p in (mock.patch.object(up, "_record", lambda *a, **k: None),
                  mock.patch.object(up, "_say", lambda *a, **k: None),
                  mock.patch.object(up, "asking_manager", lambda pid: self.manager),
                  mock.patch.object(selfprotect, "_outer_manager", lambda pid: pid),
                  mock.patch.object(selfprotect, "_stat", lambda pid: (1, self.alive[pid]) if pid in self.alive
                                    else None if pid == 900 else real_stat(pid)),
                  mock.patch.object(selfprotect, "_start_time", lambda pid: self.alive.get(pid) if pid in (900, 901)
                                    else real_start(pid))):
            p.start()
            self.addCleanup(p.stop)
        self.manager = DPKG
        self.k.kc = mock.Mock()
        self.k.kc.valuable_attempts.return_value = []
        self.k.kc.valuable_window_used.return_value = {}

    def use(self, what="remove", to=None):
        return self.k._permit_check(what, to, CLI)

    def left(self):
        return selfprotect._window_left(self.k, "unlock")

    def of(self, action):
        return [e for e in self.k.events if e["action"] == action]

    def session_window(self, seconds=300):
        """The window of a login session: whoever leads it is process 901."""
        self.alive[901] = 5
        with mock.patch.object(selfprotect, "_session_of", lambda *a: (1000, 7)), \
                mock.patch.object(selfprotect, "_session_anchor", lambda *a: {"anchor": [901, 5]}):
            self.k._unlock_until(time.time() + seconds, CLI, "unlock", account="mperez")

    def test_the_manager_opens_what_is_left_of_the_permit(self):
        self.assertEqual(self.left(), 0)
        self.use()
        self.assertTrue(590 < self.left() <= 600, self.left())
        w = self.k.windows[-1]
        self.assertEqual((w["account"], w["anchor"], w.get("loginuid"), w.get("ses")),
                         ("mperez", [900, self.BORN], None, None))
        self.assertEqual(self.of("self_unlock")[-1]["account"], "mperez")
        self.k.kc.set_valuable_windows.assert_called_with([])

    def test_it_ends_with_the_manager(self):
        self.use()
        self.k._valuable_windows()
        self.assertGreater(self.left(), 0, "the manager is at work")
        del self.alive[900]
        self.k._valuable_windows()
        self.assertEqual(self.left(), 0)
        self.assertEqual(self.of("self_lock")[-1]["why"], "session")

    def test_it_is_opened_once(self):
        self.use()
        self.k._unlock_until(0.0, None, "lock")
        self.use()
        self.assertEqual(self.left(), 0, "closed by hand, it stays closed")

    def test_a_look_by_hand_opens_nothing(self):
        self.manager = None
        self.use()
        self.assertEqual((self.left(), self.k.windows), (0, []))

    def test_a_downgrade_opens_nothing(self):
        self.k.permits["downgrade"] = {**self.k.permits.pop("remove"), "what": "downgrade", "to": "0.1.2"}
        self.assertTrue(self.use("downgrade", "0.1.2")["ok"])
        self.assertIsNotNone(self.k.permits["downgrade"]["used_at"])
        self.assertEqual(self.left(), 0)

    def test_an_open_window_that_lasts_stays_as_it_is(self):
        self.session_window(600)
        self.use()
        self.assertEqual(len(self.k.windows), 1)
        self.assertEqual(self.k.windows[0]["ses"], 7)

    def test_one_about_to_end_gives_way(self):
        self.session_window(20)
        self.use()
        self.assertTrue(590 < self.left() <= 600, self.left())
        self.assertEqual(self.k.windows[-1]["anchor"], [900, self.BORN])

    def test_one_whose_session_is_over_gives_way(self):
        """Its session ended and no round has looked yet."""
        self.session_window(600)
        del self.alive[901]
        self.use()
        self.assertEqual(self.k.windows[-1]["anchor"], [900, self.BORN])
        self.k._sessions_over()
        self.assertGreater(self.left(), 590)

    def test_without_the_kernel_programs_it_ends_too(self):
        self.k.kc = None
        self.use()
        self.k.poll()
        self.assertGreater(self.left(), 590)
        del self.alive[900]
        self.k.poll()
        self.assertEqual(self.left(), 0)

    def test_it_closes_every_guard(self):
        """What the window opened in the sysctl guard and in the core programs ends with the session too."""
        cg = mock.Mock()
        self.session_window(600)
        del self.alive[901]
        with mock.patch.object(selfprotect, "_sysctl_guard", lambda k: cg), \
                mock.patch.object(self.k, "_core_window") as core:
            self.k._sessions_over()
        cg.window.assert_called_once_with(0)
        core.assert_called_once_with()

    def test_a_guard_that_fails_does_not_keep_the_others(self):
        cg = mock.Mock()
        cg.window.side_effect = OSError("no")
        self.session_window(600)
        del self.alive[901]
        with mock.patch.object(selfprotect, "_sysctl_guard", lambda k: cg), \
                mock.patch.object(self.k, "_core_window", side_effect=ValueError("no")) as core:
            self.k._sessions_over()
        core.assert_called_once_with()
        self.assertEqual([e["why"] for e in self.k.events if e["action"] == "self_lock"], ["session"])

    def test_it_never_waits_for_the_state(self):
        self.session_window(600)
        del self.alive[901]
        held, go = threading.Event(), threading.Event()

        def hold():
            with self.k.state_lock:
                held.set()
                go.wait(10)
        t = threading.Thread(target=hold)
        t.start()
        held.wait(10)
        try:
            self.k._sessions_over()
            self.assertGreater(self.left(), 0)
        finally:
            go.set()
            t.join()
        self.k._sessions_over()
        self.assertEqual(self.left(), 0)

    def test_it_goes_on_when_the_session_ends_in_the_middle(self):
        self.session_window(600)
        self.k.kc.valuable_window_used.return_value = {"/srv/datos": 2}
        self.use()
        del self.alive[901]
        self.k._valuable_windows()
        self.assertGreater(self.left(), 0)
        self.k.kc.valuable_window_used.assert_called_once_with(1000, 7)
        self.assertEqual(self.of("valuable_window_used")[-1]["loginuid"], 1000)
        before, now = self.k.windows
        self.assertEqual((before["loginuid"], before["ses"], now.get("loginuid"), now["anchor"]),
                         (1000, 7, None, [900, self.BORN]))
        self.assertFalse(selfprotect._window_record_live(before, time.time()))
        self.k.kc.set_valuable_windows.assert_called_with([])
        del self.alive[900]
        self.k._valuable_windows()
        self.assertEqual(self.left(), 0)

    def test_without_a_removal_it_ends_with_the_session(self):
        self.session_window()
        del self.alive[901]
        self.k._valuable_windows()
        self.assertEqual(self.left(), 0)

    def test_the_window_of_another_account_ends_with_its_session(self):
        """And the removal has its own."""
        self.k.permits["remove"]["by"] = "otra"
        self.session_window(600)
        self.use()
        del self.alive[901]
        self.k._valuable_windows()
        before, now = self.k.windows
        self.assertFalse(selfprotect._window_record_live(before, time.time()))
        self.assertEqual((now["account"], now["anchor"]), ("otra", [900, self.BORN]))
        self.assertGreater(self.left(), 590)

    def test_used_first_by_the_guardian(self):
        """The guardian used it with no manager in sight: the window comes with the manager that asks afterwards."""
        p = self.k.permits["remove"]
        p.update(used_at=time.time(), used_tick=self.BORN + 1, used_by={"via": "arx"})
        with mock.patch.object(selfprotect, "package_manager", lambda *a, **k: 900):
            self.use()
        self.assertEqual(p["used_by"]["via_pid"], 900)
        self.assertGreater(self.left(), 0)


@unittest.skipUnless(os.path.isdir("/proc/self"), "reads real processes")
class TheAnchorIsARealProcess(unittest.TestCase):
    def test_the_birth_a_permit_keeps_is_the_one_a_window_looks_at(self):
        with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as p:
            w = {"anchor": [p.pid, selfprotect._stat(p.pid)[1]]}
            self.assertTrue(selfprotect._session_alive(w))
            p.stdin.close()
            p.wait(20)
            self.assertFalse(selfprotect._session_alive(w))


class TheManagerAboveAProcess(unittest.TestCase):
    TREE = {50: (49, "/usr/bin/python3.12", ["python3", "/usr/lib/arx/arx.pyz", "authorize-upgrade"]),
            49: (48, "/usr/bin/timeout", ["timeout", "20"]), 48: (47, "/usr/bin/dash", ["/bin/sh", "prerm"]),
            47: (46, "/usr/bin/dpkg", ["dpkg", "-r", "arx"]), 46: (1, "/usr/bin/bash", ["-bash"]),
            60: (61, "/usr/bin/dash", ["sh"]), 61: (1, "/usr/bin/python3.12", ["python3", "/usr/bin/dnf", "remove"]),
            70: (70, "/usr/bin/dash", ["sh"])}

    def up_from(self, pid):
        real = {"/usr/bin/dpkg", "/usr/bin/dnf"}
        with mock.patch.object(selfprotect, "_exe_argv", lambda p: self.TREE[p][1:] if p in self.TREE else None), \
                mock.patch.object(selfprotect, "_stat", lambda p: (self.TREE[p][0], 1) if p in self.TREE else None), \
                mock.patch.object(up, "_manager_idents", lambda: set()), \
                mock.patch.object(up, "_real_manager", lambda proc, pid, argv, idents:
                                  self.TREE[int(pid)][1] in real or any(a in real for a in argv[1:4])):
            return up.asking_manager(pid)

    def test_it_is_found_above_the_command(self):
        self.assertEqual(self.up_from(50), ("/usr/bin/dpkg", 47))
        self.assertEqual(self.up_from(60), ("/usr/bin/dnf", 61))

    def test_or_there_is_none(self):
        for pid in (46, 70, 999, 1, 0, None):
            self.assertIsNone(self.up_from(pid), pid)


class ARealManager(unittest.TestCase):
    def test_the_python_of_the_system_too(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        for name in ("python3.12", "platform-python3.6", "perl"):
            open(os.path.join(tmp, name), "w").close()
        script = os.path.join(tmp, "dnf")
        open(script, "w").close()
        st = os.stat(script)
        for i, (name, want) in enumerate((("python3.12", True), ("platform-python3.6", True), ("perl", False))):
            os.makedirs(os.path.join(tmp, "proc", str(i)))
            os.symlink(os.path.join(tmp, name), os.path.join(tmp, "proc", str(i), "exe"))
            got = up._real_manager(os.path.join(tmp, "proc"), str(i), [name, script], {(st.st_dev, st.st_ino)})
            self.assertEqual(got, want, name)


if __name__ == "__main__":
    unittest.main()

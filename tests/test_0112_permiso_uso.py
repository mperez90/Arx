"""El uso del permiso de quitar Arx o bajarlo de versión (0.1.2): lo anota y lo avisa el gate, con quién preguntó, cuando
pregunta un gestor de paquetes, el guardián o el propio proceso.

Con el gate de mentira de _cuentas_fake y procesos fingidos.
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cuentas_fake import CLI, GUARD, _Gate  # noqa: E402
import _fakeproc  # noqa: E402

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

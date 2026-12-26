"""0.1.2 (arxid) · Un intérprete registrado (binfmt_misc) que se pondría en lugar de lo que arranca a Arx: se avisa en alto.
Los de siempre (otra arquitectura, Java, Wine) no casan con nada de Arx.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import arxprog, binfmt, dnsearly, gate, procid, selfprotect, service  # noqa: E402

ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x03\0\x3e\0"            # x86_64
QEMU = ("enabled\ninterpreter /usr/libexec/qemu-binfmt/aarch64-binfmt-P\nflags: POCF\noffset 0\n"
        "magic 7f454c460201010000000000000000000200b700\nmask ffffffffffffff00fffffffffffffffffeffffff\n")


class _Rules(unittest.TestCase):
    def setUp(self):
        self.d, self.sys = tempfile.mkdtemp(), tempfile.mkdtemp()
        for d in (self.d, self.sys):
            self.addCleanup(shutil.rmtree, d, True)
        self.rule("status", "enabled\n")
        self.rule("register", "")
        self.paths = []
        for name, head in (("env", ELF), ("python3.12", ELF + b"py"), ("arx", b"#!/usr/bin/env python3\nPK")):
            self.paths.append(os.path.join(self.sys, name))
            with open(self.paths[-1], "wb") as f:
                f.write(head)
        for name, new in (("_listed", lambda: True), ("starters", lambda: list(self.paths)),
                          ("_own_mount", lambda: os.open(self.d, os.O_RDONLY))):
            p = mock.patch.object(binfmt, name, new)
            p.start()
            self.addCleanup(p.stop)

    def rule(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def taken(self):
        return [(r["name"], os.path.basename(p)) for r, p in binfmt.taken()]


class WhichOnesMatch(_Rules):
    def test_the_usual_ones_do_not(self):
        self.rule("qemu-aarch64", QEMU)
        self.rule("jar", "enabled\ninterpreter /usr/bin/jexec\nflags: \noffset 0\nmagic 504b0304\n")
        self.rule("wine", "enabled\ninterpreter /usr/bin/wine\nflags: \nextension .exe\n")
        self.rule("python3.12", "enabled\ninterpreter /usr/bin/python3.12\nflags: \noffset 0\nmagic cb0d0d0a\n")
        self.assertEqual(self.taken(), [])
        self.assertEqual(len(binfmt.rules()), 4)
        self.assertEqual(binfmt.findings(), [])

    def test_by_how_it_begins(self):
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: F\noffset 0\nmagic 7f454c46\n")
        self.assertEqual(self.taken(), [("a", "env")])
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: F\noffset 20\nmagic 7079\n")
        self.assertEqual(self.taken(), [("a", "python3.12")])
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: \noffset 0\nmagic 2321\nmask ffff\n")
        self.assertEqual(self.taken(), [("a", "arx")])
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: \noffset 1\nmagic 454c5600\nmask ffff1000\n")
        self.assertEqual(self.taken(), [])                       # el bit que mira la máscara no es el del fichero
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: \noffset 1\nmagic 454c5600\nmask ffff0f00\n")
        self.assertEqual(self.taken(), [("a", "env")])           # y los que no mira, dan igual
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: \noffset 250\nmagic 00000000000000000000\n")
        self.assertEqual(self.taken(), [])                       # más allá de lo que lee el núcleo

    def test_by_its_extension(self):
        self.rule("b", "enabled\ninterpreter /opt/x\nflags: \nextension .12\n")
        self.assertEqual(self.taken(), [("b", "python3.12")])

    def test_only_those_in_force(self):
        self.rule("a", "disabled\ninterpreter /opt/x\nflags: \noffset 0\nmagic 7f454c46\n")
        self.assertEqual(self.taken(), [])
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: \noffset 0\nmagic 7f454c46\n")
        self.rule("status", "disabled\n")
        self.assertEqual(self.taken(), [])
        self.rule("status", "enabled\n")
        self.assertEqual(len(self.taken()), 1)
        with mock.patch.object(binfmt, "_listed", lambda: False), mock.patch.object(binfmt, "_open") as opened:
            self.assertEqual(self.taken(), [])                   # no cargado: ni se pregunta (lo cargaría)
            opened.assert_not_called()

    def test_what_is_not_understood_is_not_a_rule(self):
        for text in ("", "enabled\n", "enabled\ninterpreter /x\noffset x\nmagic 7f\n", "enabled\ninterpreter /x\nmagic 7\n"):
            self.assertIsNone(binfmt.parse("a", text), text)


class WhereItIsRead(_Rules):
    def test_its_own_mount_or_the_one_in_its_place(self):
        info = os.path.join(self.sys, "mountinfo")
        for text, want in ((f"30 20 0:40 / {binfmt.WHERE} rw - binfmt_misc binfmt_misc rw\n", True),
                           (f"30 20 0:40 / {binfmt.WHERE} rw - autofs systemd-1 rw\n", False),       # mirarlo lo montaría
                           (f"30 20 0:40 / {binfmt.WHERE} rw - binfmt_misc b rw\n31 30 0:41 / {binfmt.WHERE} rw - tmpfs t rw\n", False),
                           ("30 20 0:40 / /mnt rw - binfmt_misc b rw\n", False), ("", False)):
            with open(info, "w") as f:
                f.write(text)
            self.assertEqual(binfmt._mounted(info), want, text)
        with mock.patch.object(binfmt, "_own_mount", side_effect=OSError(1, "x")), \
                mock.patch.object(binfmt, "_mounted", lambda: False):
            self.assertEqual(binfmt.rules(), [])
        with mock.patch.object(binfmt, "_own_mount", side_effect=OSError(1, "x")), \
                mock.patch.object(binfmt, "_mounted", lambda: True), mock.patch.object(binfmt, "WHERE", self.d):
            self.rule("jar", "enabled\ninterpreter /usr/bin/jexec\nflags: \noffset 0\nmagic 504b0304\n")
            self.assertEqual([r["name"] for r in binfmt.rules()], ["jar"])

    def test_loaded_or_not(self):
        p = os.path.join(self.sys, "filesystems")
        real = binfmt.__dict__["_listed"]
        self.assertTrue(real())
        for text, want in (("nodev\tbinfmt_misc\n", True), ("nodev\tproc\n\text4\n", False)):
            with open(p, "w") as f:
                f.write(text)
            self.assertEqual(LISTED(p), want)
        self.assertFalse(LISTED(p + "none"))

    def test_what_starts_arx(self):
        with mock.patch.object(binfmt.shutil, "which", lambda n, path=None: {"python3": self.paths[1]}.get(n)):
            got = STARTERS()
        self.assertIn(self.paths[1], got)
        self.assertIn(sys.executable, got)                       # el de quien pregunta
        self.assertEqual(len(got), len(set(got)))

    def file(self, name, text):
        p = os.path.join(self.sys, name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_the_interpreter_its_units_name(self):
        """El que dicen las órdenes instaladas y la primera línea de su script, no solo el `python3` de siempre."""
        own, other, ruby = self.file("python3.13", ""), self.file("python3.14", ""), self.file("sh2", "")
        script = self.file("arx-x", f"#!{other} -I\nx\n")
        units = [self.file("a.service", f"[Service]\nExecStart=-{own} -I /x.pyz guard\nExecStopPost=/usr/bin/env sh2 x\n"),
                 self.file("b.service", f"[Service]\nExecStart={script} gate run\nExecStart=\n"), self.sys + "/none"]
        which = {"sh2": ruby}
        with mock.patch.object(binfmt.shutil, "which", lambda n, path=None: which.get(n)), \
                mock.patch.object(service, "UNIT_PATH", units[0]), mock.patch.object(gate, "UNIT_PATH", units[1]), \
                mock.patch.object(dnsearly, "UNIT_PATH", units[2]):
            got = STARTERS()
        for p in (own, script, other, ruby):
            self.assertIn(p, got)
        self.assertNotIn("python3", got)


LISTED, STARTERS = binfmt._listed, binfmt.starters


class ItIsTold(_Rules):
    def test_which_one_and_how_to_remove_it(self):
        self.rule("a", "enabled\ninterpreter /opt/x\nflags: F\noffset 0\nmagic 7f454c46\n")
        (f,) = binfmt.findings()
        self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "high"))
        self.assertTrue("/opt/x" in f["detail"] and self.paths[0] in f["detail"] and "regla a" in f["detail"])
        self.assertEqual(f["fix"], "echo -1 | sudo tee /proc/sys/fs/binfmt_misc/a")
        self.rule("b; reboot", "enabled\ninterpreter /opt/x\x1b[0m\nflags: F\noffset 0\nmagic 7f454c46\n")
        g = next(x for x in binfmt.findings() if "reboot" in x["detail"])
        self.assertNotIn("reboot", g["fix"])                     # se copia y se pega: solo un nombre corriente
        self.assertNotIn("\x1b", g["detail"])

    def test_on_each_check_of_arx_itself(self):
        with mock.patch.object(binfmt, "findings", lambda: [{"kind": "self_tamper", "fp_key": "x"}]), \
                mock.patch.object(service, "_units", list), mock.patch.object(service, "_runs_from_package", lambda: False), \
                mock.patch.object(service.config, "read_json", lambda *a: {}):
            self.assertEqual([f["fp_key"] for f in service.self_check(())], ["x"])
        with mock.patch.object(binfmt, "findings", side_effect=OSError), \
                mock.patch.object(service, "_units", list), mock.patch.object(service, "_runs_from_package", lambda: False), \
                mock.patch.object(service.config, "read_json", lambda *a: {}):
            self.assertEqual(service.self_check(()), [])

    def test_a_gate_started_through_one_is_not_the_gate(self):
        """Lo que ejecuta el núcleo es el intérprete registrado, aunque lleve la orden de la unidad."""
        from test_0112_cuentas_rev_identidad import FakeProcs, GATE_ARGV
        real = arxprog.why_not
        fake = FakeProcs()
        fake.add(600, 1, exe="/opt/x/python3", argv=GATE_ARGV, start=4000)
        fake.main, fake.started = {"arx-gate.service": 600}, {"arx-gate.service": 40.0}
        fake.members, fake.cgroup = {"arx-gate.service": [600]}, {600: "/system.slice/arx-gate.service"}
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)
        for p in fake.patches():
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual(selfprotect._main_pid("arx-gate.service"), 600)
        selfprotect.forget_identity()
        with mock.patch.object(arxprog, "why_not", real), \
                mock.patch.object(procid, "_status", lambda pid: {"uid": [0] * 4, "tracerpid": 0}), \
                mock.patch.object(procid, "running_exe", lambda pid: "/opt/x/python3"), \
                mock.patch.object(procid, "system_file", lambda p: None), \
                mock.patch.object(arxprog, "_exe_stat", lambda pid: mock.Mock(st_dev=1, st_ino=pid)):
            arxprog._own_exe.clear()
            self.addCleanup(arxprog._own_exe.clear)
            self.assertIsNone(selfprotect._main_pid("arx-gate.service"))
            self.assertEqual(selfprotect._refused["arx-gate.service"], {600: "interpreter: /opt/x/python3 is not the system's"})
            k = selfprotect.Keeper({})
            k._identity_events(selfprotect.arx_procs())
        ev = [e for e in k.events if e["action"] == "self_identity_refused"]
        self.assertEqual([(e["pid"], e["unit"], e["main"]) for e in ev], [(600, "arx-gate.service", True)])
        (f,) = [f for f in selfprotect.findings(ev)]
        self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "crit"))
        self.assertIn("/opt/x/python3", f["detail"])


if __name__ == "__main__":
    unittest.main()

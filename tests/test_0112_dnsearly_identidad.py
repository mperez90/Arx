"""0.1.2 · el vigía del DNS (arx-dnsearly.service) en el modelo de identidad de Arx: es su MainPID de systemd (comprobado:
hijo de pid 1, con los argumentos del vigía) y lo que desciende de él, nunca lo que esté en su cgroup. Lo ajeno que
aparezca en su cgroup no recibe rol en el núcleo y el gate lo barre como en el del guardián. Y en el núcleo, el vigía es
protegido como objetivo pero, como actor, uno de fuera: no puede con el guardián, el gate ni sus hijos."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm, dnsearly, selfprotect  # noqa: E402
from test_0112_cuentas_rev_identidad import _SweepBase  # noqa: E402

WATCH_ARGV = ["/usr/bin/python3.12", "-I", "-S", "/usr/lib/arx/arx.pyz", "service", "dns-watch"]


class _WithWatch(_SweepBase):
    def setUp(self):
        super().setUp()
        unit = tempfile.NamedTemporaryFile(delete=False)   # su unidad, instalada
        unit.close()
        self.addCleanup(os.unlink, unit.name)
        p = mock.patch.object(dnsearly, "UNIT_PATH", unit.name)
        p.start()
        self.addCleanup(p.stop)
        self.f.add(700, 1, argv=WATCH_ARGV, start=3000)     # el vigía: lo arrancó systemd a los 30 s
        self.f.main["arx-dnsearly.service"] = 700
        self.f.started["arx-dnsearly.service"] = 30.0
        self.f.types["arx-dnsearly.service"] = "notify"
        self.f.members["arx-dnsearly.service"] = [700]
        self.f.cgroup[700] = "/arx.slice/arx-dnsearly.service"
        self.tree["arx-dnsearly.service"] = {"/cg/arx-dnsearly.service": [700]}
        self.unit["arx-dnsearly.service"] = {"ActiveState": "active", "ControlPID": "0", "MainPID": "700"}


class TheWatchIsItsMainPid(_WithWatch):
    def test_its_main_pid_has_its_role(self):
        procs = selfprotect.arx_procs()
        self.assertEqual((procs[500], procs[600], procs[700]), (bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE, bpflsm.ROLE_WATCH))

    def test_a_pid_root_writes_into_its_cgroup_gets_no_role_and_is_swept(self):
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.f.members["arx-dnsearly.service"].append(777)
        self.tree["arx-dnsearly.service"]["/cg/arx-dnsearly.service"].append(777)
        self.assertNotIn(777, selfprotect.arx_procs())
        self.sweep()
        self.assertEqual(self.killed, [777])
        ev = [e for e in self.k.events if e["action"] == "self_foreign_killed"]
        self.assertEqual((ev[0]["unit"], ev[0]["pids"]), ("arx-dnsearly.service", [777]))

    def test_a_main_pid_that_is_not_the_watch_is_nobody(self):
        """Un drop-in con otro ExecStart: el MainPID no tiene los argumentos del vigía."""
        self.f.add(700, 1, exe="/usr/bin/bash", argv=["/bin/bash", "-c", "sleep 1d"], start=3000)
        self.assertNotIn(700, selfprotect.arx_procs())

    def test_a_guard_that_is_not_the_watch_is_not_taken_for_it(self):
        self.f.add(700, 1, argv=["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "guard"], start=3000)
        self.assertNotIn(700, selfprotect.arx_procs())

    def test_its_moved_cgroup_is_told_under_its_own_unit(self):
        self.f.cgroup[700] = "/system.slice/otra.service"
        with mock.patch.object(selfprotect, "_unit_cgroup", lambda unit, *a, **k: f"/arx.slice/{unit}"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"):
            self.k._identity_events(selfprotect.arx_procs())
        moved = [e for e in self.k.events if e["action"] == "self_moved_cgroup"]
        self.assertEqual([(e["unit"], e["pid"]) for e in moved], [("arx-dnsearly.service", 700)])

    def test_without_its_unit_installed_it_is_not_asked_about(self):
        with mock.patch.object(dnsearly, "UNIT_PATH", os.path.join(tempfile.gettempdir(), "no-existe.service")):
            self.assertNotIn("arx-dnsearly.service", selfprotect._identity_units())
        self.assertIn("arx-dnsearly.service", selfprotect._identity_units())


class WhatArxInstalledStaysInstalled(unittest.TestCase):
    """Que el vigía está instalado lo dice lo que Arx selló de sí mismo (self.json), no solo el fichero de su unidad:
    borrar ese fichero no lo saca de la identidad, del barrido ni de los drop-ins, y el guardián lo avisa en alto."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.unit = os.path.join(self.d, "arx-dnsearly.service")
        from arx.modules import service
        guard_unit = os.path.join(self.d, "arx.service")   # Arx instalado: solo entonces se echa en falta al vigía
        open(guard_unit, "w").close()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                               "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")}),
                  mock.patch.object(dnsearly, "UNIT_PATH", self.unit),
                  mock.patch.object(service, "UNIT_PATH", guard_unit)):
            p.start()
            self.addCleanup(p.stop)

    def seal(self):
        from arx.modules import integrity, service
        with open(self.unit, "w") as f:
            f.write("[Unit]\n")
        with mock.patch.object(integrity, "register_own", lambda *a: None):
            service._seal_extra([self.unit], add=True)

    def test_its_unit_file_removed_by_root_keeps_it_in_and_is_told(self):
        self.seal()
        os.unlink(self.unit)
        self.assertTrue(dnsearly.installed())
        self.assertIn("arx-dnsearly.service", selfprotect._identity_units())
        self.assertIn(selfprotect.DROPIN_DNS, selfprotect._dropins_wanted())
        out = dnsearly.findings()
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("high", "self_tamper")])
        self.assertIn(self.unit, out[0]["detail"])

    def test_looking_does_not_create_the_state_directory(self):
        gone = os.path.join(self.d, "nadie", "state")
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": gone}), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None):
            self.assertFalse(dnsearly.sealed())
            self.assertFalse(dnsearly.installed())
        self.assertFalse(os.path.exists(gone))

    def test_never_installed_is_not_there(self):
        self.assertFalse(dnsearly.installed())
        self.assertNotIn("arx-dnsearly.service", selfprotect._identity_units())
        self.assertNotIn(selfprotect.DROPIN_DNS, selfprotect._dropins_wanted())
        self.assertEqual(dnsearly.findings(), [])

    def test_uninstalled_by_arx_is_gone(self):
        from arx.modules import integrity, service
        self.seal()
        os.unlink(self.unit)
        with mock.patch.object(integrity, "forget_own", lambda *a: None):
            service._seal_extra([self.unit], add=False)
        self.assertFalse(dnsearly.installed())

    def test_doctor_says_its_unit_is_missing(self):
        from arx.modules import doctor
        self.seal()
        os.unlink(self.unit)
        with mock.patch.object(doctor, "_systemd", lambda: True), \
                mock.patch.object(doctor, "_dns_watch_units", lambda: (True, dnsearly.installed())):
            got = doctor.check_dns_boot({})
        self.assertEqual(got["status"], doctor.FAIL)


class TheKernelTreatsItAsAnOutsiderWhenItActs(unittest.TestCase):
    def tail(self):
        return selfprotect_tail()

    def test_against_the_guard_the_gate_and_their_children(self):
        code = self.tail()
        i_watch = code.index(("jeq_imm", 5, bpflsm.ROLE_WATCH, "outsider"))
        i_child = code.index(("jne_imm", 5, bpflsm.ROLE_CHILD, "allow"))
        self.assertLess(i_watch, i_child)                   # antes de «el guardián o el gate: pasa»
        self.assertEqual(code[i_watch - 1], bpflsm.ldx_w(5, 0, 0))   # el rol de quien actúa

    def test_the_watch_role_is_its_own(self):
        self.assertEqual(len({bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE, bpflsm.ROLE_WATCH, bpflsm.ROLE_CHILD}), 4)

    def test_the_programs_with_it_assemble(self):
        code = bpflsm.kill_program({"kill": 1, "ptrace": 2, "tgid": 100}, 3, 4, 5)
        self.assertEqual(len(code) % 8, 0)
        imms = {int.from_bytes(code[i + 4:i + 8], "little", signed=True) for i in range(0, len(code), 8)
                if code[i] == 0x15 and code[i + 1] & 0x0F == 5}
        self.assertIn(bpflsm.ROLE_WATCH, imms)               # jeq r5, ROLE_WATCH


def selfprotect_tail():
    return bpflsm._self_tail(3, 4, 5, pid1_rules=True)


if __name__ == "__main__":
    unittest.main()

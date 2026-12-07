"""v0.1.0 · W3 · programas que corren sin fichero en disco: memfd y ejecutables borrados.

Hasta la 0.0.9.2 «/memfd:x (deleted)» se quedaba en «/memfd:x» y pasaba como un ejecutable más (media), y un dropper
que se borra a sí mismo tras arrancar no tenía aviso propio. Ahora:
  · desde memoria → crit (salvo el memfd:runc_cloned de los runtimes de contenedores);
  · desde un ejecutable borrado que no volvió → high (si volvió, es una actualización pendiente de reinicio);
  · la respuesta guarda primero una copia de /proc/<pid>/exe en la cuarentena (la única copia que existe) y después
    suspende; nunca borra nada del sistema.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import execwatch, response, sensors  # noqa: E402


class FakeProc(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.parents, self.names = {}, {}
        for target, name, value in ((sensors, "_proc_ppid", lambda pid: self.parents.get(pid)),
                                    (sensors, "_proc_exe_name", lambda pid: self.names.get(pid, "")),
                                    (execwatch, "_stat", lambda pid: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def proc(self, pid, exe_link, back=None):
        d = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(d, "root"), exist_ok=True)
        os.symlink(exe_link, os.path.join(d, "exe"))
        if back:  # la ruta volvió a existir, vista desde la raíz del proceso
            p = os.path.join(d, "root", back.lstrip("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").close()

    def detect(self):
        return sensors.detect_fileless(self.root)

    def test_a_program_running_from_memory_is_critical_and_grouped(self):
        self.proc(100, "/memfd:kworker (deleted)")
        self.proc(101, "/memfd:kworker (deleted)")
        ev = self.detect()
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]["kind"], ev[0]["sev"]), ("fileless_exec", "crit"))
        self.assertEqual(ev[0]["target"]["pids"], [100, 101])
        self.assertEqual(ev[0]["fp_key"], "fileless_exec|/memfd:kworker")

    def test_the_container_runtimes_own_memfd_is_not_an_alert(self):
        self.proc(110, "/memfd:runc_cloned:/proc/self/exe (deleted)")
        self.proc(111, "/memfd:x (deleted)")
        self.parents[111], self.names[50] = 50, "runc"
        self.assertEqual(self.detect(), [])

    def test_a_deleted_executable_that_did_not_come_back_is_high(self):
        self.proc(120, "/tmp/.x/payload (deleted)")
        ev = self.detect()
        self.assertEqual((ev[0]["sev"], ev[0]["target"]["fileless"]), ("high", "deleted"))

    def test_an_upgraded_binary_waiting_for_a_restart_is_not_an_alert(self):
        self.proc(130, "/usr/sbin/nginx (deleted)", back="/usr/sbin/nginx")
        self.assertEqual(self.detect(), [])

    def test_ordinary_programs_are_left_alone(self):
        self.proc(140, "/usr/bin/bash")
        self.assertEqual(self.detect(), [])


class Contain(unittest.TestCase):
    def setUp(self):
        self.blocks, self.signals, self.quarantined = [], [], []
        for name, value in (
                ("quarantine_file", lambda path, source=None: (self.quarantined.append((path, source)),
                                                               "/var/lib/arx/vault/q-1-memfd")[1]),
                ("_signal", lambda pid, sig, **k: (self.signals.append(pid), True)[1]),
                ("register_block", lambda finding, revert, **k: self.blocks.append(revert)),
                ("_is_own_process", lambda pid: pid == 999)):
            p = mock.patch.object(response, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_evidence_first_then_suspend_and_never_arx(self):
        f = {"kind": "fileless_exec", "sev": "crit", "detail": "x",
             "target": {"exe": "/memfd:kworker", "pids": [100, 999], "fileless": "memfd"}}
        status, revert = response._contain_fileless(f["target"], f)
        self.assertEqual(self.quarantined, [("/memfd:kworker", "/proc/100/exe")])
        self.assertEqual(self.signals, [100])
        self.assertEqual(revert["tool"], "sigstop")
        self.assertIn("cuarentena", status)

    def test_the_plan_is_tier_one_and_reversible(self):
        plan = response.classify({"kind": "fileless_exec", "sev": "crit"})
        self.assertEqual((plan["tier"], plan["reversible"]), (1, True))
        self.assertEqual(response.brake_class({"kind": "fileless_exec"}), "proc")


if __name__ == "__main__":
    unittest.main()

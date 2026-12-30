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
import shutil
import struct

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import execwatch, procring, response, sensors  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class FakeProc(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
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


@_fakeproc.isolated
class Contain(unittest.TestCase):
    def setUp(self):
        self.blocks, self.signals, self.quarantined = [], [], []
        for name, value in (
                ("quarantine_file", lambda path, source=None, remove=True: (self.quarantined.append((path, source, remove)),
                                                                            "/var/lib/arx/vault/q-1-memfd")[1]),
                ("_signal", lambda pid, sig, **k: (self.signals.append(pid), True)[1]),
                ("register_block", lambda finding, revert, **k: self.blocks.append(revert)),
                ("_is_own_process", lambda pid: pid == 999)):
            p = mock.patch.object(response, name, value)
            p.start()
            self.addCleanup(p.stop)
        # 0.1.2: sin el nacimiento del sensor se suspende con el de ahora (un pid inventado no tiene /proc)
        p = mock.patch.object(response.procsig, "birth_of", lambda pid: 7)
        p.start()
        self.addCleanup(p.stop)

    def test_evidence_first_then_suspend_and_never_arx(self):
        f = {"kind": "fileless_exec", "sev": "crit", "detail": "x",
             "target": {"exe": "/memfd:kworker", "pids": [100, 999], "fileless": "memfd"}}
        status, revert = response._contain_fileless(f["target"], f)
        self.assertEqual(self.quarantined, [("/memfd:kworker", "/proc/100/exe", False)])  # copia, nunca borra
        self.assertEqual(self.signals, [100])
        self.assertEqual(revert["tool"], "sigstop")
        self.assertIn("cuarentena", status)

    def test_the_plan_is_tier_one_and_reversible(self):
        plan = response.classify({"kind": "fileless_exec", "sev": "crit"})
        self.assertEqual((plan["tier"], plan["reversible"]), (1, True))
        self.assertEqual(response.brake_class({"kind": "fileless_exec"}), "proc")


class EvidenceNeverDeletes(unittest.TestCase):
    """La copia de /proc/<pid>/exe nunca borra la ruta: en un contenedor, esa ruta del host puede ser otro fichero."""

    def test_copy_only_keeps_the_host_file(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        host_file = os.path.join(d, "usr-bin-foo")
        with open(host_file, "wb") as f:
            f.write(b"binario del host")
        src = os.path.join(d, "proc-exe")
        with open(src, "wb") as f:
            f.write(b"lo que corre en el contenedor")
        q = response.quarantine_file(host_file, source=src, remove=False)
        self.assertTrue(q and os.path.exists(q))
        self.assertTrue(os.path.exists(host_file))


@_fakeproc.isolated
class Ptrace(unittest.TestCase):
    def setUp(self):
        self.cg = {}
        p = mock.patch.object(sensors, "_proc_cgroup", lambda pid: self.cg.get(pid, ""))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(sensors.os, "readlink", lambda path: {"/proc/1234/exe": "/usr/sbin/sshd"}.get(path, "/usr/bin/x"))
        p.start()
        self.addCleanup(p.stop)

    def line(self, exe="/tmp/.k", pid=777, a1="4d2", success="yes", auid="4294967295"):
        return (f'type=SYSCALL msg=audit(1765000000.1:42): arch=c000003e syscall=101 success={success} exit=0 '
                f'a0=10 a1={a1} a2=0 a3=0 pid={pid} auid={auid} uid=0 comm="k" exe="{exe}" key="arx_ptrace"')

    def test_attaching_to_sshd_is_critical(self):
        ev = sensors.read_ptrace_events([self.line()])
        self.assertEqual((ev[0]["kind"], ev[0]["sev"]), ("ptrace_attach", "crit"))
        self.assertEqual(ev[0]["target"]["victim_pid"], 1234)

    def test_a_denied_attach_is_not_reported(self):
        self.assertEqual(sensors.read_ptrace_events([self.line(success="no")]), [])

    def test_a_debugger_in_a_login_session_is_info(self):
        ev = sensors.read_ptrace_events([self.line(exe="/usr/bin/strace", a1="64", auid="1000")])
        self.assertEqual(ev[0]["sev"], "info")

    def test_a_service_that_attaches_is_high(self):
        self.cg[777] = "system.slice/web.service"
        ev = sensors.read_ptrace_events([self.line(exe="/usr/bin/python3.12", a1="64")])
        self.assertEqual(ev[0]["sev"], "high")

    def connector(self, what, *numbers, at=1765000000.1):
        """Un aviso del conector de procesos, con el reloj puesto en `at`."""
        body = struct.pack("=I", procring.CN_IDX_PROC).ljust(20, b"\0") + struct.pack("=IIQ", what, 0, 0) + struct.pack("=IIII", *numbers)
        with mock.patch.object(procring.time, "time", return_value=at), mock.patch.object(procring.time, "monotonic", return_value=0.0):
            procring.feed(struct.pack("=I", 16 + len(body)).ljust(16, b"\0") + body)

    def attach(self, *events, **line):
        """Lo que se dice del enganche de un servicio después de esos avisos."""
        procring.clear()
        self.addCleanup(procring.clear)
        self.cg[777] = "system.slice/web.service"
        with mock.patch.object(procring, "_stat", return_value=None), \
                mock.patch.object(procring, "_read", return_value=b"0::/system.slice/web.service\n"):
            for what, *numbers in events:
                self.connector(what, *numbers)
        return sensors.read_ptrace_events([self.line(**{"exe": "/usr/bin/strace", "a1": "64", **line})])

    def test_a_service_that_attaches_to_its_own_child_is_info(self):
        (one,) = self.attach((procring.FORK, 777, 777, 100, 100), (procring.PTRACE, 100, 100, 777, 777))
        self.assertEqual(one["sev"], "info")
        self.assertIn("hijo suyo", one["detail"])
        from arx.modules.response import tier1
        status, undo = tier1._respond_ptrace(one, one["target"], {}, None)
        self.assertIn("solo se registra", status)
        self.assertIsNone(undo)

    def test_a_child_of_somebody_else_is_not_its_own(self):
        for events in (
                [(procring.FORK, 555, 555, 100, 100), (procring.PTRACE, 100, 100, 777, 777)],
                [(procring.PTRACE, 100, 100, 777, 777)],                                          # no se sabe de quién es
                [(procring.FORK, 777, 777, 100, 100)],                                            # no consta el enganche
                [(procring.FORK, 777, 777, 100, 100), (procring.PTRACE, 100, 100, 777, 777), (procring.PTRACE, 90, 90, 777, 777)]):
            (one,) = self.attach(*events)
            self.assertEqual(one["sev"], "high", events)

    def test_the_record_of_the_kernel_says_which_one_it_was(self):
        """`strace -p` prueba primero con un hijo suyo, que acaba enseguida, y después se engancha a quien se le pidió."""
        procring.clear()
        self.addCleanup(procring.clear)
        self.cg[777] = "system.slice/web.service"
        with mock.patch.object(procring, "_stat", return_value=None), \
                mock.patch.object(procring, "_read", return_value=b"0::/system.slice/web.service\n"):
            for what, *numbers in ((procring.FORK, 777, 777, 100, 100), (procring.PTRACE, 100, 100, 777, 777),
                                   (procring.PTRACE, 90, 90, 777, 777)):
                self.connector(what, *numbers)
        line = self.line(exe="/usr/bin/strace", a1="7")                       # el 7 de su contenedor
        for opid, sev in ((100, "info"), (90, "high"), (7, "high")):
            (one,) = sensors.read_ptrace_events(
                [line, f'type=OBJ_PID msg=audit(1765000000.1:42): opid={opid} oauid=-1 ouid=0 oses=-1 ocomm="x"OAUID="unset"'])
            self.assertEqual((one["sev"], one["target"]["victim_pid"]), (sev, opid))
        (one,) = sensors.read_ptrace_events([line, "type=OBJ_PID msg=audit(1765000000.1:43): opid=100 oauid=-1"])
        self.assertEqual((one["sev"], one["target"]["victim_pid"]), ("high", 7))     # de otro evento

    def test_another_moment_does_not_count(self):
        procring.clear()
        self.addCleanup(procring.clear)
        with mock.patch.object(procring, "_stat", return_value=(777, 1)):
            procring.observe_attach(777, 100, 1765000000.1)
        self.assertTrue(procring.attached(777, 1765000001.0)[0])
        self.assertFalse(procring.attached(777, 1765000009.0)[0])
        self.assertFalse(procring.attached(777, None)[0])
        procring.lost(1765000002.0)
        self.assertEqual(procring.attached(777, 1765000000.1), (False, ""))

    def test_its_own_child_with_the_name_of_sshd_is_critical(self):
        (one,) = self.attach((procring.FORK, 777, 777, 100, 100), (procring.PTRACE, 100, 100, 777, 777), a1="4d2",
                             exe="/tmp/strace")             # uno de paquete da otra gravedad, esté o no en este servidor
        self.assertEqual(one["sev"], "crit")

    def test_a_service_that_has_already_exited_is_still_a_service(self):
        procring.clear()
        self.addCleanup(procring.clear)
        with mock.patch.object(procring, "_stat", return_value=(1, 1)), \
                mock.patch.object(procring, "_read", return_value=b"0::/system.slice/web.service\n"):
            procring.observe_attach(777, 100, 1765000000.1)
        (one,) = sensors.read_ptrace_events([self.line(exe="/usr/bin/strace", a1="64")])
        self.assertEqual(one["sev"], "high")

    def test_what_is_kept_has_a_size(self):
        procring.clear()
        self.addCleanup(procring.clear)
        for n in range(procring.BIRTHS_MAX + 5):
            procring._note_birth(1, n)
        with mock.patch.object(procring, "_read", return_value=b""):
            for n in range(procring.TRACERS_MAX + 5):
                procring.observe_attach(5000 + n, 7, 1.0)
            for n in range(procring.OWN_MAX + 5):
                procring._note_birth(4000, 10_000 + n)
                procring.observe_attach(4000, 10_000 + n, 1.0)
        self.assertEqual(len(procring._tracers[4000]["own"]), procring.OWN_MAX)
        self.assertEqual((len(procring._born), len(procring._tracers)), (procring.BIRTHS_MAX, procring.TRACERS_MAX))

    def test_the_response_only_suspends_and_never_touches_files(self):
        calls = []
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: calls.append(a)), \
                mock.patch.object(response, "_signal", lambda pid, sig, **k: True), \
                mock.patch.object(response, "register_block", lambda f, r, **k: None), \
                mock.patch.object(response, "_is_own_process", lambda pid: False):
            status, revert = response._suspend_tracer({"pid": 777, "exe": "/usr/bin/gdb"}, {"kind": "ptrace_attach"})
        self.assertEqual(calls, [])
        self.assertEqual(revert["pids"], [777])


@_fakeproc.isolated
class TracerReleasesItsVictim(unittest.TestCase):
    """Revisión de la fase 1: suspender al rastreador deja a la víctima parada si estaba en «t» (tracing stop): sshd sin
    aceptar a nadie durante una hora. Entonces se termina al rastreador (el núcleo la suelta), con su copia antes."""

    def run_(self, victim_state):
        sigs, copies = [], []
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: copies.append((a, k)) or "/v/q"), \
                mock.patch.object(response, "_signal", lambda pid, sig, **k: sigs.append(sig) or True), \
                mock.patch.object(response, "register_block", lambda f, r, **k: None), \
                mock.patch.object(response, "_is_own_process", lambda pid: False), \
                mock.patch.object(response, "_proc_state", lambda pid: victim_state):
            out = response._suspend_tracer({"pid": 777, "exe": "/tmp/.x", "victim_pid": 900, "victim_exe": "sshd"},
                                           {"kind": "ptrace_attach"})
        return out, sigs, copies

    def test_a_stopped_victim_is_released(self):
        import signal
        (status, revert), sigs, copies = self.run_("t")
        self.assertEqual(sigs, [signal.SIGSTOP, signal.SIGKILL])
        self.assertIsNone(revert)
        self.assertEqual(copies[0][1].get("remove"), False)  # copia de evidencia, nunca borra
        self.assertIn("sshd", status)

    def test_a_running_victim_only_suspends_the_tracer(self):
        import signal
        (status, revert), sigs, _ = self.run_("S")
        self.assertEqual(sigs, [signal.SIGSTOP])
        self.assertEqual(revert["tool"], "sigstop")


class LearnedAndAdopted(FakeProc):
    """CI (lab de contenedores, 2026-12-08): el agente del runner corre con su binario borrado (/tmp/provjobd…). Un
    agente legítimo así nunca se aprendía y, al actualizar con --enforce, se habría suspendido. Lo borrado se aprende,
    se acepta y una base antigua lo adopta una vez; lo que corre desde memoria, nunca."""

    def test_what_was_learned_is_not_reported_and_memfd_never_is(self):
        self.proc(120, "/tmp/provjobd123 (deleted)")
        self.proc(121, "/memfd:x (deleted)")
        self.assertEqual(sensors.fileless_items(self.root), ["/tmp/provjobd123"])
        ev = sensors.detect_fileless(self.root, known={"/tmp/provjobd123", "/memfd:x"})
        self.assertEqual([e["target"]["exe"] for e in ev], ["/memfd:x"])
        self.assertNotIn("set", ev[0])

    def test_a_deleted_program_can_be_accepted(self):
        self.proc(122, "/opt/agent/bin/agent (deleted)")
        ev = self.detect()
        self.assertEqual((ev[0]["set"], ev[0]["item"]), ("fileless", "/opt/agent/bin/agent"))

    def test_an_old_baseline_adopts_the_deleted_once_and_never_memfd(self):
        from arx.modules import baseline, guard
        self.proc(123, "/tmp/provjobd9 (deleted)")
        self.proc(124, "/memfd:y (deleted)")
        real = sensors.detect_fileless
        with mock.patch.object(sensors, "detect_fileless", lambda known=(): real(self.root, known)), \
                mock.patch.object(baseline, "adopt_items") as adopt:
            out = guard._fileless({})
        adopt.assert_called_once_with("fileless", ["/tmp/provjobd9"])
        self.assertEqual(sorted((f["sev"], f["kind"]) for f in out), [("crit", "fileless_exec"),
                                                                       ("info", "fileless_exec")])
        self.assertEqual(response.classify(next(f for f in out if f["sev"] == "info"))["tier"], 0)



if __name__ == "__main__":
    unittest.main()

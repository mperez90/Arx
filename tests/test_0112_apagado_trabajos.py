"""0.1.2 · apagado: Arx da por bueno solo un apagado de verdad, y vuelve si se cancela.

  · los trabajos de systemd se leen por su socket privado (ListJobs), sin lanzar ningún proceso, y solo si al otro lado
    está PID 1; si no contesta, `systemctl list-jobs`;
  · un apagado es un start de shutdown.target con uno de reboot, poweroff, halt, kexec, soft-reboot o final.target y el
    del servicio que lo acaba (systemd-reboot.service…), con el nombre exacto, o PID 1 ya es systemd-shutdown;
  · el gate lo comprueba por su cuenta; si el apagado se cancela, vuelve a arrancar al guardián y al vigía y lo avisa;
  · que el vigía está instalado queda en el estado sellado del gate."""
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, sdbus  # noqa: E402
from arx.modules import dnsearly, selfprotect  # noqa: E402


def job(i, unit, kind):
    return (i, unit, kind, "waiting", f"/org/freedesktop/systemd1/job/{i}", "/org/freedesktop/systemd1/unit/x")


JOBS = [job(12, "poweroff.target", "start"), job(13, "shutdown.target", "start"), job(7, "arx.service", "stop")]
SVC = {"reboot.target": "systemd-reboot.service", "poweroff.target": "systemd-poweroff.service",
       "halt.target": "systemd-halt.service", "kexec.target": "systemd-kexec.service",
       "soft-reboot.target": "systemd-soft-reboot.service", "final.target": "systemd-reboot.service"}


def real(target="reboot.target"):
    """Los trabajos de un apagado de verdad hacia ese destino."""
    return [(target, "start"), (SVC[target], "start"), ("shutdown.target", "start")]


class _Clean(unittest.TestCase):
    """Lo que es de todo el proceso (el reposo del disco del gate, lo que vio sdbus) empieza y acaba limpio."""

    def setUp(self):
        from arx.modules import gate
        self.addCleanup(gate._rested.clear)
        self.addCleanup(config._rest.update, on=False)
        self.addCleanup(sdbus._bus.update, vfs=None, foreign=None)
        sdbus._bus.update(vfs=None, foreign=None)


class FakeManager:
    """systemd de mentira: EXTERNAL, BEGIN y org.freedesktop.systemd1.Manager (ListJobs, StartUnit y el SystemState)."""

    def __init__(self, path, jobs, error=None, state="running", reply_sig=None):
        self.jobs, self.error, self.state, self.reply_sig = jobs, error, state, reply_sig
        self.members, self.started = [], []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(4)
        threading.Thread(target=self.loop, daemon=True).start()

    def close(self):
        self.srv.close()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        with c:
            buf, ok = b"", False
            while b"BEGIN\r\n" not in buf:
                got = c.recv(256)
                if not got:
                    return
                buf += got
                if not ok and b"AUTH EXTERNAL" in buf and buf.endswith(b"\r\n"):
                    c.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    ok = True
            rest = buf.split(b"BEGIN\r\n", 1)[1]
            while len(rest) < 16:
                rest += c.recv(4096)
            body_len, serial, fields_len = struct.unpack_from("<III", rest, 4)
            total = 16 + fields_len + ((-(16 + fields_len)) % 8) + body_len
            while len(rest) < total:
                rest += c.recv(4096)
            r = sdbus._Reader(rest, 12)
            fields = dict(r.read("a(yv)"))
            r.align(8)
            member = fields.get(3)
            self.members.append(member)
            h, body = sdbus._Writer(), sdbus._Writer()
            if self.error:
                h.b += b"l" + bytes([3, 1, 1]) + struct.pack("<II", 0, 99)
                h.write("a(yv)", [(4, ("s", self.error)), (5, ("u", serial))])
            else:
                if member == "ListJobs":
                    sig = "a(usssoo)"
                    body.write(sig, self.jobs)
                elif member == "Get":
                    sig = "v"
                    body.write(sig, ("s", self.state))
                else:                                   # StartUnit
                    sig = "o"
                    self.started.append(sdbus._Reader(rest, r.p).read("s"))
                    body.write(sig, "/org/freedesktop/systemd1/job/99")
                sig = self.reply_sig or sig
                h.b += b"l" + bytes([2, 1, 1]) + struct.pack("<II", len(body.b), 99)
                h.write("a(yv)", [(5, ("u", serial)), (8, ("g", sig))])
            h.align(8)
            c.sendall(bytes(h.b) + bytes(body.b))


class _Socket(_Clean):
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "private")
        p = mock.patch.object(sdbus, "BEGIN_PAUSE_S", 0.0)
        p.start()
        self.addCleanup(p.stop)

    def fake(self, *a, **k):
        f = FakeManager(self.path, *a, **k)
        self.addCleanup(f.close)
        return f


class TheJobsFromItsSocket(_Socket):
    def test_list_jobs_says_each_unit_and_what_is_pending(self):
        f = self.fake(JOBS)
        self.assertEqual(sdbus.list_jobs(self.path),
                         [("poweroff.target", "start"), ("shutdown.target", "start"), ("arx.service", "stop")])
        self.assertEqual(f.members, ["ListJobs"])

    def test_an_error_nobody_listening_or_another_reply_is_none(self):
        self.fake(JOBS, error="org.freedesktop.DBus.Error.AccessDenied")
        self.assertIsNone(sdbus.list_jobs(self.path))
        self.assertIsNone(sdbus.list_jobs(os.path.join(self.d, "nadie")))

    def test_a_reply_with_another_signature_is_none(self):
        self.fake(JOBS, reply_sig="as")
        self.assertIsNone(sdbus.list_jobs(self.path))

    def test_the_private_socket_only_counts_with_pid_1_on_the_other_side(self):
        self.fake(JOBS)
        with mock.patch.object(sdbus, "PRIVATE", self.path):
            self.assertIsNone(sdbus.list_jobs(self.path))          # otro proceso al otro lado: nada
            self.assertEqual(sdbus.foreign()["why"], "peer_pid")
            with mock.patch.object(sdbus, "_peer_pid", lambda s: 1), \
                    mock.patch.object(sdbus, "_check_peer", lambda s, deadline=None: None):
                self.assertEqual(len(sdbus.list_jobs(self.path)), 3)

    def test_system_state_and_start_unit(self):
        f = self.fake(JOBS, state="degraded")
        self.assertEqual(sdbus.system_state(self.path), "degraded")
        self.assertTrue(sdbus.start_unit("arx.service", path=self.path))
        self.assertEqual(f.started, ["arx.service"])


class OnlyARealShutdown(unittest.TestCase):
    def test_exact_names_start_jobs_and_shutdown_target(self):
        self.assertTrue(selfprotect.shutdown_in(real() + [("arx.service", "stop")]))
        for unit in ("poweroff.target", "halt.target", "kexec.target", "soft-reboot.target", "final.target"):
            self.assertTrue(selfprotect.shutdown_in(real(unit)), unit)

    def test_without_the_service_that_ends_it_it_is_not_a_shutdown(self):
        """shutdown.target y final.target llegan también como dependencia de otra unidad: sin el trabajo del servicio
        que lleva a PID 1 a systemd-shutdown, no es un apagado."""
        self.assertFalse(selfprotect.shutdown_in([("final.target", "start"), ("shutdown.target", "start")]))
        self.assertFalse(selfprotect.shutdown_in([("reboot.target", "start"), ("shutdown.target", "start"),
                                                  ("systemd-reboot.service", "stop")]))
        self.assertFalse(selfprotect.shutdown_in([("reboot.target", "start"), ("shutdown.target", "start"),
                                                  ("systemd-rebootx.service", "start")]))

    def test_a_unit_with_a_similar_name_is_not_a_shutdown(self):
        for unit in ("reboot.target-x.service", "x@reboot.target.service", "media-usb-reboot.target.mount"):
            self.assertFalse(selfprotect.shutdown_in([(unit, "start"), ("arx.service", "stop")]), unit)
            self.assertFalse(selfprotect.shutdown_in([(unit, "start"), ("shutdown.target", "start")]), unit)

    def test_without_shutdown_target_or_with_another_kind_of_job_neither(self):
        self.assertFalse(selfprotect.shutdown_in([("reboot.target", "start"), ("arx.service", "stop")]))
        self.assertFalse(selfprotect.shutdown_in([("reboot.target", "stop"), ("shutdown.target", "start")]))
        self.assertFalse(selfprotect.shutdown_in([("shutdown.target", "start")]))

    def test_systemctl_columns_are_read_the_same(self):
        out = mock.Mock(stdout="12 reboot.target-x.service start waiting\n7 arx.service stop running\n", returncode=0)
        self.assertIs(selfprotect.shutting_down(lambda *a, **k: out), False)
        out = mock.Mock(stdout="12 reboot.target start waiting\n13 shutdown.target start waiting\n"
                        "14 systemd-reboot.service start waiting\n", returncode=0)
        self.assertTrue(selfprotect.shutting_down(lambda *a, **k: out))

    def test_pid_1_already_systemd_shutdown_is_a_shutdown(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "1"))
        os.symlink("/usr/lib/systemd/systemd-shutdown", os.path.join(d, "1", "exe"))
        self.assertTrue(selfprotect.pid1_shutting_down(d))
        os.unlink(os.path.join(d, "1", "exe"))
        os.symlink("/usr/lib/systemd/systemd", os.path.join(d, "1", "exe"))
        self.assertFalse(selfprotect.pid1_shutting_down(d))
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: True), \
                mock.patch.object(selfprotect, "systemd_jobs", side_effect=AssertionError("no hace falta")):
            self.assertTrue(selfprotect.shutting_down())

    def test_the_dns_watch_decides_with_the_same_check(self):
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "systemd_jobs",
                                  lambda run=None: [("reboot.target-x.service", "start"), ("shutdown.target", "start")]):
            self.assertIs(dnsearly.shutting_down(), False)


class TheShutdownCheckUsesThem(_Clean):
    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False),
                  mock.patch.dict(selfprotect._jobs_seen, {"at": float("-inf"), "jobs": None})):
            p.start()
            self.addCleanup(p.stop)

    def test_as_root_no_process_is_launched(self):
        reads = []
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: reads.append(1) or
                                  real("poweroff.target") + [("arx.service", "stop")]), \
                mock.patch.object(selfprotect.subprocess, "run", side_effect=AssertionError("sin procesos")):
            jobs = selfprotect.systemd_jobs()
            self.assertTrue(selfprotect.shutting_down())
        self.assertEqual(len(reads), 1)                 # una sola lectura para las dos preguntas de la misma vuelta
        self.assertTrue(selfprotect.stop_pending(jobs, "arx.service"))
        self.assertFalse(selfprotect.stop_pending(jobs, "arx-gate.service"))

    def test_without_an_answer_from_the_socket_systemctl_says_it(self):
        out = mock.Mock(stdout="9 reboot.target start waiting\n10 shutdown.target start waiting\n"
                        "11 systemd-reboot.service start waiting\n", returncode=0)
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: None), \
                mock.patch.object(selfprotect.subprocess, "run", lambda *a, **k: out):
            self.assertTrue(selfprotect.shutting_down())

    def test_neither_is_not_a_no(self):
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: None), \
                mock.patch.object(selfprotect.subprocess, "run", side_effect=PermissionError("nunca lanza procesos")):
            self.assertIsNone(selfprotect.shutting_down())


class ACancelledShutdownBringsArxBack(_Clean):
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                               "ARX_CONFIG_DIR": os.path.join(self.d, "c")}),
                  mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False),
                  mock.patch.object(selfprotect, "SHUTDOWN_MARK", os.path.join(self.d, "shutdown-seen"))):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        self.k = selfprotect.Keeper({"protect": {"enabled": True}})
        self.addCleanup(selfprotect.forget_identity)
        self.started = []
        self.now = 1000.0

    def follow(self, jobs, state, units=None):
        self.now += 1.0
        listed = None if jobs is None else [(i, u, k) for i, (u, k) in enumerate(jobs, 1)]
        with mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: None if jobs is None else
                               (listed if ids else jobs)), \
                mock.patch.object(sdbus, "system_state", lambda path=None: state), \
                mock.patch.object(sdbus, "start_unit", lambda unit, mode="replace", path=None:
                                  self.started.append(unit) or True), \
                mock.patch.object(selfprotect, "_unit_state", lambda u: (units or {}).get(u, "inactive")), \
                mock.patch.object(selfprotect, "_unit_procs", lambda u: False), \
                mock.patch.object(dnsearly, "installed", lambda ask=True: True), \
                mock.patch.object(selfprotect, "local_fs_ready", lambda: True), \
                mock.patch.object(selfprotect, "REVIVE_TIMER", os.path.join(self.d, "sin-temporizador")):
            self.k._follow_shutdown(self.now)

    def test_cancelled_it_starts_the_guard_and_the_dns_watch_and_says_so(self):
        self.k.shutdown = True
        self.follow(real(), "stopping")
        self.assertTrue(self.k.shutdown)                # sigue el apagado: nada
        self.assertEqual(self.started, [])
        self.follow([], "running")
        self.assertFalse(self.k.shutdown)
        self.assertEqual(self.started, ["arx.service", "arx-dnsearly.service"])
        self.assertEqual([e for e in self.k.events if e["action"] == "self_shutdown_cancelled"], [])   # aún no han vuelto
        self.now += selfprotect.RETURN_FIRST_S
        self.follow([], "running", units={"arx.service": "active", "arx-dnsearly.service": "active"})
        f = selfprotect.findings([e for e in self.k.events if e["action"] == "self_shutdown_cancelled"])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")])
        self.assertIn("se canceló", f[0]["detail"])
        self.assertIn("arx.service, arx-dnsearly.service", f[0]["detail"])   # lo que de verdad volvió

    def test_the_guard_turns_the_gate_event_into_a_high_finding(self):
        from arx.modules import gate
        out = gate.findings([{"at": time.time(), "action": "self_shutdown_cancelled",
                              "started": ["arx.service", "arx-dnsearly.service"]}])
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("high", "self_tamper")])
        self.assertIn("arx.service, arx-dnsearly.service", out[0]["detail"])

    def test_without_reading_both_nothing_is_started(self):
        self.k.shutdown = True
        self.follow(None, "running")
        self.follow([], None)
        self.follow([], "stopping")
        self.assertTrue(self.k.shutdown)
        self.assertEqual(self.started, [])

    def test_nothing_to_follow_without_an_accepted_shutdown(self):
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            self.follow([], "running")
        self.assertEqual(self.started, [])

    def test_the_gate_notices_the_shutdown_even_if_the_guard_did_not_say_it(self):
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}), \
                mock.patch.object(selfprotect, "shutting_down", side_effect=AssertionError("ni se pregunta")):
            self.k._follow_shutdown()                   # el guardián en marcha: nada que mirar
        self.assertFalse(self.k.shutdown)
        for verdict in (False, None):
            with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "inactive"}), \
                    mock.patch.object(selfprotect, "shutting_down", lambda v=verdict: v):
                self.k._follow_shutdown()
            self.assertFalse(self.k.shutdown)
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "deactivating"}), \
                mock.patch.object(selfprotect, "shutting_down", lambda: True):
            self.k._follow_shutdown()
        self.assertTrue(self.k.shutdown)                 # y si luego se cancela, Arx vuelve
        self.follow([], "running")
        self.assertIn("arx.service", self.started)

    def test_what_comes_back_is_what_the_shutdown_stopped(self):
        timer = os.path.join(self.d, "arx-revive.timer")
        with mock.patch.object(selfprotect, "REVIVE_TIMER", timer), \
                mock.patch.object(dnsearly, "installed", lambda ask=True: False):
            self.assertEqual(selfprotect.return_units(), ["arx.service"])
            open(timer, "w").close()
            self.assertEqual(selfprotect.return_units(), ["arx.service", "arx-revive.timer"])
        with mock.patch.object(selfprotect, "REVIVE_TIMER", timer), \
                mock.patch.object(dnsearly, "installed", lambda ask=True: True):
            self.assertEqual(selfprotect.return_units(), ["arx.service", "arx-dnsearly.service", "arx-revive.timer"])


class TheGateStaysToTheEnd(unittest.TestCase):
    def test_its_unit_is_outside_the_shutdown_transaction(self):
        from arx.modules import gate
        text = gate.unit_text("/usr/bin/arx")
        unit = text.split("[Service]")[0]
        self.assertIn("DefaultDependencies=no\n", unit)
        self.assertNotIn("Conflicts=", unit)            # ningún choque con shutdown.target: el apagado no lo para
        self.assertIn("After=local-fs.target sysinit.target\n", unit)
        self.assertIn("Before=arx.service\n", unit)

    def test_when_pid_1_is_systemd_shutdown_it_leaves_like_with_sigterm(self):
        import signal as _signal
        from arx.modules import gate
        g = mock.Mock(stop=threading.Event(), stop_signal=None)
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False):
            self.assertFalse(gate._leave_if_final(g))
        self.assertFalse(g.stop.is_set())
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: True):
            self.assertTrue(gate._leave_if_final(g))
        self.assertTrue(g.stop.is_set())
        self.assertEqual(g.stop_signal, _signal.SIGTERM)


class TheGateRemembersTheDnsWatch(_Clean):
    def setUp(self):
        super().setUp()
        from arx.modules import service
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.unit = os.path.join(self.d, "arx-dnsearly.service")
        self.guard_unit = os.path.join(self.d, "arx.service")
        open(self.guard_unit, "w").close()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                               "ARX_CONFIG_DIR": os.path.join(self.d, "c")}),
                  mock.patch.object(dnsearly, "UNIT_PATH", self.unit),
                  mock.patch.object(service, "UNIT_PATH", self.guard_unit),
                  mock.patch.object(selfprotect, "SHUTDOWN_MARK", os.path.join(self.d, "shutdown-seen"))):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        self.addCleanup(selfprotect.forget_identity)

    def test_once_seen_it_stays_through_a_restart_until_arx_is_removed_with_its_permit(self):
        k = selfprotect.Keeper({"protect": {"enabled": True}})
        with open(self.unit, "w") as f:
            f.write("[Unit]\n")
        k._remember_dns_watch()
        self.assertTrue(k.dns_watch)
        os.unlink(self.unit)                             # la unidad y lo sellado, fuera
        k2 = selfprotect.Keeper({"protect": {"enabled": True}})   # el gate vuelve: su estado lo recuerda
        k2._remember_dns_watch()
        self.assertTrue(dnsearly.installed())
        self.assertIn("arx-dnsearly.service", selfprotect._identity_units())
        out = dnsearly.findings()
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("high", "self_tamper")])
        k2.permits["remove"] = {"until": time.time() + 60}
        k2._remember_dns_watch()
        self.assertFalse(dnsearly.installed())

    def test_outside_the_gate_it_asks_it(self):
        selfprotect.forget_identity()
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"dnsearly": True}):
            self.assertTrue(dnsearly.installed())
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None):
            self.assertFalse(dnsearly.installed())


class WritesFinishBeforeLeaving(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_orphan_temps_of_dead_processes_go_and_live_ones_stay(self):
        dead = 4194300                                   # un pid que no existe
        for name in (f".findings.json.{dead}.0123abcd.tmp", f".findings.json.{os.getppid()}.0123abcd.tmp",
                     "findings.json", ".findings.json.x.tmp"):
            open(os.path.join(self.d, name), "w").close()
        self.assertEqual(config.clean_orphan_temps([self.d]), 1)
        self.assertEqual(sorted(os.listdir(self.d)), sorted([f".findings.json.{os.getppid()}.0123abcd.tmp",
                                                             "findings.json", ".findings.json.x.tmp"]))

    def test_leaving_waits_for_a_write_in_progress_and_holds_the_rest(self):
        stripes = [threading.RLock() for _ in range(4)]   # los de la prueba (los de verdad se quedan tomados al salir)
        started, finished = threading.Event(), threading.Event()

        def writer():
            with stripes[2]:
                started.set()
                time.sleep(0.3)
                finished.set()
        t = threading.Thread(target=writer)
        t.start()
        started.wait(5)
        held = []
        with mock.patch.object(config, "locked", lambda name, timeout=None: mock.MagicMock()):
            q = threading.Thread(target=lambda: (config.quiesce_writes(5.0, stripes), held.append(finished.is_set())))
            q.start()
            q.join(10)
        t.join(5)
        self.assertEqual(held, [True])                  # esperó a que terminara la escritura en curso
        self.assertFalse(stripes[2].acquire(timeout=0.05))   # y los cerrojos se quedan tomados hasta la salida

    def test_quiesce_has_a_budget(self):
        stripes = [threading.RLock()]
        release = threading.Event()
        self.addCleanup(release.set)

        def holder():
            with stripes[0]:
                release.wait(10)
        t = threading.Thread(target=holder, daemon=True)
        t.start()
        time.sleep(0.05)
        with mock.patch.object(config, "locked", lambda name, timeout=None: mock.MagicMock()):
            t0 = time.monotonic()
            q = threading.Thread(target=config.quiesce_writes, args=(0.3, stripes), daemon=True)
            q.start()
            q.join(5)
        self.assertFalse(q.is_alive())
        self.assertLess(time.monotonic() - t0, 3.0)
        release.set()
        t.join(5)


if __name__ == "__main__":
    unittest.main()

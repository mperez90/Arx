"""0.1.2 · apagado: Arx sigue el apagado hasta el final.

  · el gate no entra en la transacción del apagado y lo sigue el apagado en su propio hilo (nunca en el que contesta a fanotify); mientras tanto no escribe en el
    disco; si el apagado se cancela, o sigue a medias SHUTDOWN_STUCK_S con PID 1 todavía systemd, vuelve a escribir,
    arranca lo que el apagado paró (a medias, sin sus dependencias) y lo avisa; y lo retoma si él mismo vuelve a
    arrancar;
  · en el socket privado de systemd, quien contesta tiene que ser systemd: el extremo del otro lado es de PID 1 o, para
    quien no puede leer los descriptores de PID 1, es el socket que el gate comprobó;
  · PID 1 ya es systemd-shutdown se sabe también por su nombre;
  · una salida aceptada sale aunque no se pueda crear su hilo, y la del vigía cabe en su plazo desde el SIGTERM;
  · desinstalar Arx hace que el gate olvide al vigía."""
import json
import os
import shutil
import signal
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
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, sdbus  # noqa: E402
from arx.modules import dnsearly, gate, selfprotect, service, vitals  # noqa: E402

REAL = [("reboot.target", "start"), ("systemd-reboot.service", "start"), ("shutdown.target", "start")]
LINUX = sys.platform.startswith("linux")
INSTALLED = dnsearly.installed


class _Clean(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(gate._rested.clear)
        self.addCleanup(config._rest.update, on=False)
        self.addCleanup(sdbus._bus.update, vfs=None, foreign=None)
        sdbus._bus.update(vfs=None, foreign=None)
        config._rest["on"] = False


# ── las unidades ─────────────────────────────────────────────────────────────
class TheUnits(unittest.TestCase):
    def test_the_gate_can_ask_who_is_on_the_other_side_of_a_socket(self):
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_NETLINK\n", gate.unit_text("/usr/bin/arx"))


# ── PID 1 ya es systemd-shutdown ─────────────────────────────────────────────
class TheEndByItsName(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        os.makedirs(os.path.join(self.proc, "1"))

    def comm(self, name):
        with open(os.path.join(self.proc, "1", "comm"), "w") as f:
            f.write(name + "\n")

    def test_its_name_says_it_without_reading_its_executable(self):
        self.comm("systemd-shutdow")                    # sin /proc/1/exe (quien no tiene ptrace sobre PID 1)
        self.assertTrue(selfprotect.pid1_shutting_down(self.proc))
        self.comm("systemd")
        self.assertFalse(selfprotect.pid1_shutting_down(self.proc))

    def test_either_of_the_two(self):
        self.comm("systemd")
        os.symlink("/usr/lib/systemd/systemd-shutdown", os.path.join(self.proc, "1", "exe"))
        self.assertTrue(selfprotect.pid1_shutting_down(self.proc))


# ── la salida ────────────────────────────────────────────────────────────────
class TheExitDeadline(unittest.TestCase):
    def test_with_its_thread(self):
        made = []

        class T:
            def __init__(self, *a):
                made.append(a)
                self.daemon = False

            def start(self):
                pass
        self.assertEqual(selfprotect._exit_deadline(0, 5.0, timer=T), "thread")
        self.assertEqual(made[0][0], 5.0)

    def test_without_a_thread_the_kernel_clock_ends_it(self):
        class NoThread:
            def __init__(self, *a):
                self.daemon = False

            def start(self):
                raise RuntimeError("can't start new thread")
        armed = []
        with mock.patch.object(selfprotect.signal, "getsignal", lambda s: signal.SIG_DFL), \
                mock.patch.object(selfprotect.signal, "setitimer", lambda which, t: armed.append((which, t))):
            self.assertEqual(selfprotect._exit_deadline(0, 3.0, timer=NoThread), "alarm")
        self.assertEqual(armed, [(signal.ITIMER_REAL, 3.0)])
        with mock.patch.object(selfprotect.signal, "getsignal", lambda s: (lambda *a: None)), \
                mock.patch.object(selfprotect.signal, "setitimer", side_effect=AssertionError("no")):
            self.assertEqual(selfprotect._exit_deadline(0, 3.0, timer=NoThread), "none")

    def test_an_accepted_exit_leaves_also_without_its_thread(self):
        """Con el tope de tareas alcanzado: sale igual (lo de atexit y la salida, sin el hilo del plazo)."""
        out = []
        with mock.patch.object(selfprotect, "_exit_deadline", lambda code, budget: "alarm"), \
                mock.patch.object(selfprotect.atexit, "_run_exitfuncs", lambda: out.append("atexit")), \
                mock.patch.object(selfprotect.config, "quiesce_writes", lambda budget: out.append("quiesce")), \
                mock.patch.object(selfprotect.os, "_exit", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                selfprotect.exit_now(0, 2.0, first=lambda: out.append("first"))
        self.assertEqual(out, ["first", "atexit", "quiesce"])


class TheWatchLeavesWithinItsTime(unittest.TestCase):
    def test_the_budget_counts_from_the_sigterm(self):
        pol = selfprotect.StopPolicy({}, exit_budget=7.0, stop_deadline=9.0)
        self.assertEqual(pol._leave_budget(), 7.0)            # sin SIGTERM: el de siempre
        pol._term_at = time.monotonic() - 5.0                 # decidir se llevó 5 s
        self.assertAlmostEqual(pol._leave_budget(), 4.0, delta=0.2)
        pol._term_at = time.monotonic() - 30.0
        self.assertEqual(pol._leave_budget(), selfprotect.LEAVE_MIN_S)

    def test_the_signal_starts_the_count(self):
        pol = selfprotect.StopPolicy({}, stop_deadline=9.0)
        with mock.patch.object(pol, "handle", lambda watch=True: False):
            pol.on_term(15, None)
        self.assertIsNotNone(pol._term_at)
        self.assertLess(time.monotonic() - pol._term_at, 1.0)

    def test_its_deadline_is_below_what_systemd_waits(self):
        self.assertIn("TimeoutStopSec=10s\n", dnsearly.unit_text("/usr/bin/arx"))
        self.assertLess(dnsearly.STOP_DEADLINE_S, 10.0)
        self.assertLessEqual(dnsearly.EXIT_BUDGET_S, dnsearly.STOP_DEADLINE_S)


# ── quién contesta en el socket privado de systemd ───────────────────────────
class WhoAnswers(_Clean):
    def check(self, peer=77, held=True, vfs=(5, 9), published=None):
        s = mock.Mock()
        with mock.patch.object(sdbus, "_peer_inode", lambda sock, timeout=0: peer), \
                mock.patch.object(sdbus, "_pid1_holds", lambda ino, proc="/proc": held), \
                mock.patch.object(sdbus, "_vfs_of", lambda ino, timeout=0: vfs), \
                mock.patch.object(sdbus, "published", lambda path=None: published):
            return sdbus._check_peer(s)

    def test_one_of_pid_1s_sockets_is_systemd_and_its_identity_is_kept(self):
        self.assertIsNone(self.check())
        self.assertEqual(sdbus.verified(), (5, 9))
        self.assertIsNone(sdbus.foreign())

    def test_a_socket_that_is_not_pid_1s_is_not_systemd(self):
        with self.assertRaises(sdbus.Foreign):
            self.check(held=False)
        self.assertEqual(sdbus.foreign()["why"], "not_pid1")
        self.assertIsNone(sdbus.verified())

    def test_without_pid_1s_descriptors_the_one_the_gate_checked(self):
        self.assertIsNone(self.check(held=None, published=(5, 9)))
        with self.assertRaises(sdbus.Foreign):
            self.check(held=None, published=(6, 9))
        self.assertEqual(sdbus.foreign()["why"], "not_verified")

    def test_what_cannot_be_known_is_not_a_yes_and_not_an_alert(self):
        for kw in ({"peer": None}, {"held": None, "published": None}, {"held": None, "published": (5, 9), "vfs": None}):
            sdbus._bus.update(foreign=None)
            with self.assertRaises(sdbus.Error) as ctx:
                self.check(**kw)
            self.assertNotIsInstance(ctx.exception, sdbus.Foreign)
            self.assertIsNone(sdbus.foreign())

    def test_every_query_on_the_private_socket_checks_it_after_its_answer_to_auth(self):
        from test_0112_apagado_trabajos import JOBS, FakeManager
        path = os.path.join(self.d, "private")
        f = FakeManager(path, JOBS)
        self.addCleanup(f.close)
        seen = []

        def check(s, deadline=None):
            seen.append(s.fileno() >= 0)
            raise sdbus._foreign("not_pid1")
        with mock.patch.object(sdbus, "PRIVATE", path), mock.patch.object(sdbus, "BEGIN_PAUSE_S", 0.0), \
                mock.patch.object(sdbus, "_peer_pid", lambda s: 1), mock.patch.object(sdbus, "_check_peer", check):
            self.assertIsNone(sdbus.list_jobs(path))
            self.assertIsNone(sdbus.system_state(path))
            self.assertFalse(sdbus.start_unit("arx.service", path=path))
        self.assertEqual(len(seen), 3)                  # una vez por consulta, y ninguna se reintenta
        self.assertEqual(f.members, [])                 # nada llegó a preguntarse
        self.assertEqual(f.started, [])

    def test_the_gate_publishes_what_it_checked_and_only_root_counts(self):
        path = os.path.join(self.d, "systemd-bus")
        self.assertFalse(sdbus.publish(path))           # nada comprobado aún
        sdbus._bus["vfs"] = (11, 22)
        with mock.patch.object(sdbus, "_owner_ok", lambda st: True):
            self.assertTrue(sdbus.publish(path))
            self.assertEqual(sdbus.published(path), (11, 22))
            before = os.stat(path).st_mtime_ns
            self.assertTrue(sdbus.publish(path))            # sin cambios: no se reescribe
            self.assertEqual(os.stat(path).st_mtime_ns, before)
        with mock.patch.object(sdbus, "_owner_ok", lambda st: False):
            self.assertIsNone(sdbus.published(path))         # de otro, o escribible por otros: no vale
        self.assertFalse(sdbus._owner_ok(mock.Mock(st_uid=0, st_mode=0o100666)))
        self.assertFalse(sdbus._owner_ok(mock.Mock(st_uid=1000, st_mode=0o100644)))
        self.assertTrue(sdbus._owner_ok(mock.Mock(st_uid=0, st_mode=0o100644)))

    def test_without_systemd_on_the_other_side_systemctl_is_not_asked_either(self):
        sdbus._foreign("not_pid1")
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None: None), \
                mock.patch.dict(selfprotect._jobs_seen, {"at": float("-inf"), "jobs": None}), \
                mock.patch.object(selfprotect.subprocess, "run", side_effect=AssertionError("no se pregunta")):
            self.assertIsNone(selfprotect.systemd_jobs())
            self.assertEqual(selfprotect._systemd_show("arx.service", ("MainPID",)), {})

    def test_the_gate_and_the_watch_never_fall_back_to_systemctl(self):
        from arx.modules import pkgdb
        with mock.patch.object(pkgdb, "NO_PROCESSES", True), \
                mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None: None), \
                mock.patch.dict(selfprotect._jobs_seen, {"at": float("-inf"), "jobs": None}), \
                mock.patch.object(selfprotect.subprocess, "run", side_effect=AssertionError("no lanza procesos")):
            self.assertIsNone(selfprotect.systemd_jobs())


class WhoseDescriptor(_Clean):
    def test_whose_descriptor_it_is(self):
        proc = os.path.join(self.d, "proc")
        os.makedirs(os.path.join(proc, "1", "fd"))
        os.symlink("socket:[4242]", os.path.join(proc, "1", "fd", "7"))
        os.symlink("/dev/null", os.path.join(proc, "1", "fd", "0"))
        self.assertTrue(sdbus._pid1_holds(4242, proc))
        self.assertFalse(sdbus._pid1_holds(4243, proc))
        self.assertIsNone(sdbus._pid1_holds(4242, os.path.join(self.d, "nada")))

    def test_without_ptrace_over_pid_1_the_list_is_seen_but_not_the_links(self):
        """Como el vigía (sin CAP_SYS_PTRACE): /proc/1/fd se lista, pero cada enlace da EACCES. Eso es no poder
        saberlo, no un «no es de PID 1»."""
        proc = os.path.join(self.d, "proc")
        os.makedirs(os.path.join(proc, "1", "fd"))
        os.symlink("socket:[4242]", os.path.join(proc, "1", "fd", "7"))
        with mock.patch.object(sdbus.os, "readlink", side_effect=PermissionError(13, "Permission denied")):
            self.assertIsNone(sdbus._pid1_holds(4242, proc))
        gone = [FileNotFoundError(2, "gone"), "socket:[4242]"]
        with mock.patch.object(sdbus.os, "listdir", lambda p: ["3", "7"]), \
                mock.patch.object(sdbus.os, "readlink", side_effect=gone):
            self.assertTrue(sdbus._pid1_holds(4242, proc))        # uno cerrado entre medias no corta la búsqueda


@unittest.skipUnless(LINUX and hasattr(socket, "AF_NETLINK"), "sock_diag: Linux")
class SockDiag(_Clean):
    def setUp(self):
        super().setUp()
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        if sdbus._peer_inode(a) is None:   # un contenedor sin sock_diag de unix: aquí no se puede medir
            self.skipTest("sock_diag (unix) no disponible aquí")

    def test_the_other_end_and_the_file_it_came_through(self):
        path = os.path.join(self.d, "s")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(1)
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(c.close)
        c.connect(path)
        a, _ = srv.accept()
        self.addCleanup(a.close)
        peer = sdbus._peer_inode(c)
        self.assertEqual(peer, os.fstat(a.fileno()).st_ino)
        st = os.stat(path)
        self.assertEqual(sdbus._vfs_of(peer)[0], st.st_ino)    # el extremo aceptado lleva el fichero del que escucha
        self.assertEqual(sdbus._vfs_of(peer), sdbus._vfs_of(os.fstat(srv.fileno()).st_ino))


class TheReplySignature(unittest.TestCase):
    def test_getall_with_another_signature_is_none(self):
        from test_0112_cuentas_sdbus import FakeSystemd

        class Odd(FakeSystemd):
            @staticmethod
            def reply(fields, props):
                body = sdbus._Writer()
                body.write("a{sv}", [(k, (t, v)) for k, (t, v) in props.items()])
                h = sdbus._Writer()
                h.b += b"l" + bytes([2, 1, 1]) + struct.pack("<II", len(body.b), 99)
                h.write("a(yv)", [(5, ("u", fields[-1])), (8, ("g", "as"))])
                h.align(8)
                return bytes(h.b) + bytes(body.b)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "private")
        sd = Odd(path)
        self.addCleanup(sd.close)
        with mock.patch.object(sdbus, "BEGIN_PAUSE_S", 0.0), mock.patch.object(sdbus, "TIMEOUT_S", 0.5):
            self.assertIsNone(sdbus.show("arx.service", ("ActiveState",), path=path))


# ── el gate sigue el apagado ─────────────────────────────────────────────────
class _Gate(_Clean):
    def setUp(self):
        super().setUp()
        self.mark = os.path.join(self.d, "shutdown-seen")
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                               "ARX_CONFIG_DIR": os.path.join(self.d, "c")}),
                  mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False),
                  mock.patch.object(selfprotect, "SHUTDOWN_MARK", self.mark),
                  mock.patch.object(selfprotect, "REVIVE_TIMER", os.path.join(self.d, "sin-temporizador")),
                  mock.patch.object(dnsearly, "installed", lambda ask=True: True)):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        self.addCleanup(selfprotect.forget_identity)
        self.started, self.states, self.modes = [], {}, set()
        self.k = selfprotect.Keeper({"protect": {"enabled": True}})

    def follow(self, jobs, state, now=None, units=None):
        with mock.patch.object(sdbus, "list_jobs", lambda path=None: jobs), \
                mock.patch.object(sdbus, "system_state", lambda path=None: state), \
                mock.patch.object(sdbus, "start_unit", lambda unit, mode="replace", path=None:
                                  self.started.append(unit) or self.modes.add(mode) or True), \
                mock.patch.object(selfprotect, "_unit_state", lambda u: (units or {}).get(u, "inactive")), \
                mock.patch.object(selfprotect, "_unit_procs", lambda u: (units or {}).get(u) == "procs"):
            self.k._follow_shutdown(now)

    def begin(self, at):
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "deactivating"}), \
                mock.patch.object(selfprotect, "shutting_down", lambda: True):
            self.k._follow_shutdown(at)
        self.assertTrue(self.k.shutdown)


class TheGateFollowsItInItsOwnThread(_Gate):
    def test_its_sweep_does_not_follow_it(self):
        calls = []
        with mock.patch.object(self.k, "_follow_shutdown", lambda now=None: calls.append(1)):
            try:
                self.k.sync({"protect": {"enabled": False}})
            except Exception:  # noqa: BLE001 - lo demás del repaso no importa aquí
                pass
        self.assertEqual(calls, [])                     # el hilo que contesta a fanotify no espera a systemd

    def test_its_thread_follows_it(self):
        calls = threading.Event()
        with mock.patch.object(selfprotect, "FOLLOW_S", 0.01), \
                mock.patch.object(self.k, "_follow_shutdown", lambda now=None: calls.set()), \
                mock.patch.object(self.k, "_follow_bus", lambda: None):
            self.assertTrue(self.k.start_follow())
            self.assertTrue(calls.wait(5))
            names = [t.name for t in threading.enumerate()]
            self.k._follow_stop.set()
        self.assertIn("arx-gate-shutdown", names)


class WhileItShutsDownTheGateDoesNotWrite(_Gate):
    def test_soft_writes_wait_in_memory_and_others_are_refused(self):
        self.begin(100.0)
        self.assertTrue(config.disk_resting())
        p = os.path.join(self.d, "s", "x.json")
        self.assertTrue(config.write_json(p, {"a": 1}, soft=True))
        self.assertFalse(os.path.exists(p))
        self.assertEqual(config.read_json(p, None), {"a": 1})   # lo de memoria, para quien lo lee
        with self.assertRaises(OSError):
            config.write_json(os.path.join(self.d, "s", "y.json"), {"b": 2})
        run = os.path.join(self.d, "run")
        with mock.patch.object(config, "_rests", lambda path: not str(path).startswith(run)):
            os.makedirs(run)
            self.assertTrue(config.write_json(os.path.join(run, "z.json"), {"c": 3}))   # /run sí
        self.follow([], "running", 101.0)                    # se cancela: lo que esperaba, al disco
        self.assertFalse(config.disk_resting())
        with open(p) as f:
            self.assertEqual(json.load(f), {"a": 1})

    def test_its_events_wait_and_are_written_after(self):
        path = os.path.join(self.d, "s", "events.jsonl")
        self.begin(100.0)
        gate._append_events([{"action": "x"}], path)
        self.assertFalse(os.path.exists(path))
        self.follow([], "running", 101.0)
        with open(path) as f:
            self.assertEqual([json.loads(x)["action"] for x in f], ["x"])

    def test_its_verifier_state_waits_too_and_its_close_leaves_it_as_it_was(self):
        from arx import accounts
        self.begin(100.0)
        state = os.path.join(self.d, "s", accounts.GATE_STATE)
        before = os.path.exists(state) and open(state, "rb").read()
        self.k._persist_auth()
        self.assertTrue(self.k._auth_dirty)
        self.k._auth_nv = 5
        self.k.close()                                       # el final: ni época nueva ni escritura
        self.assertEqual(self.k._auth_nv, 5)
        self.assertEqual(os.path.exists(state) and open(state, "rb").read(), before)

    def test_a_gate_that_starts_again_takes_it_up_where_the_other_left_it(self):
        self.begin(time.monotonic())
        self.assertTrue(os.path.exists(self.mark))
        config._rest["on"] = False
        k2 = selfprotect.Keeper({"protect": {"enabled": True}})
        self.assertTrue(k2.shutdown)
        self.assertTrue(config.disk_resting())
        self.k = k2
        self.follow([], "running")                           # ya se había cancelado: Arx vuelve igual
        self.assertIn("arx.service", self.started)
        self.assertEqual(self.modes, {"replace"})
        self.assertFalse(os.path.exists(self.mark))


class AShutdownHalfwayForTooLong(_Gate):
    def test_after_its_time_arx_is_back_and_it_is_said(self):
        self.begin(100.0)
        self.k.shutdown_power = True
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S - 1)
        self.assertEqual(self.started, [])                   # aún dentro de lo que tarda un apagado
        self.assertTrue(config.disk_resting())
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1)
        self.assertEqual(self.started, ["arx.service", "arx-dnsearly.service"])
        self.assertEqual(self.modes, {"ignore-dependencies"})   # solo su trabajo: lo que se sigue parando no lo detiene
        self.assertFalse(self.k.shutdown_power)              # systemd ya no puede con el guardián
        self.assertFalse(config.disk_resting())              # y el gate vuelve a escribir
        ev = [e for e in self.k.events if e["action"] == "self_shutdown_stuck"]
        self.assertEqual(len(ev), 1)
        f = selfprotect.findings(ev)
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")])
        self.assertIn("a medias", f[0]["detail"])
        # después, cada STUCK_RETRY_S, solo lo que siga parado (y sin repetir el aviso si no hubo que arrancar nada)
        t = 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1
        self.follow(REAL, "stopping", t + selfprotect.STUCK_RETRY_S - 1)
        self.assertEqual(len(self.started), 2)
        self.follow(REAL, "stopping", t + selfprotect.STUCK_RETRY_S + 1,
                    units={"arx.service": "active", "arx-dnsearly.service": "active"})
        self.assertEqual(len(self.started), 2)
        self.assertEqual(len([e for e in self.k.events if e["action"] == "self_shutdown_stuck"]), 1)
        self.follow(REAL, "stopping", t + 2 * selfprotect.STUCK_RETRY_S + 2, units={"arx.service": "active"})
        self.assertEqual(self.started[2:], ["arx-dnsearly.service"])   # el vigía, cuando su parada ya terminó
        self.assertEqual(len([e for e in self.k.events if e["action"] == "self_shutdown_stuck"]), 2)

    def test_one_that_refused_its_stop_is_still_there_and_is_not_started_twice(self):
        """Un proceso que negó su parada sigue en su cgroup aunque systemd dé la unidad por caída."""
        self.begin(100.0)
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1,
                    units={"arx.service": "procs", "arx-dnsearly.service": "active"})
        self.assertEqual(self.started, [])
        self.follow([], "running", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 2,
                    units={"arx.service": "procs", "arx-dnsearly.service": "active"})
        self.assertEqual(self.started, [])

    def test_at_the_end_nothing_is_started(self):
        self.begin(100.0)
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: True):
            self.follow(REAL, "stopping", 100.0 + 10 * selfprotect.SHUTDOWN_STUCK_S)
        self.assertEqual(self.started, [])

    def test_once_given_up_as_stuck_it_no_longer_stops_the_guard(self):
        self.begin(100.0)
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1)
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall(b'{"op": "shutdown"}\n')
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 7), \
                mock.patch.object(selfprotect, "_procs_of", lambda unit, root=None: [7] if unit == "arx.service" else []), \
                mock.patch.object(selfprotect, "shutting_down", lambda: True):
            self.k._handle(b)
        reply = json.loads(a.recv(4096).decode())
        self.assertEqual(reply, {"ok": False, "why": "stuck"})
        self.assertFalse(self.k.shutdown_power)
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
        with mock.patch.object(selfprotect, "shutting_down", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: reply if req.get("op") == "shutdown" else {}):
            self.assertIsNone(pol.decide())


class TheBusIsSaid(_Gate):
    def test_once_an_hour(self):
        with mock.patch.object(sdbus, "publish", lambda path=None: True):
            self.k._follow_bus()
            self.assertEqual(self.k.events, [])
            sdbus._foreign("not_pid1")
            self.k._follow_bus()
            self.k._follow_bus()
        ev = [e for e in self.k.events if e["action"] == "self_systemd_bus"]
        self.assertEqual(len(ev), 1)
        f = selfprotect.findings(ev)
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")])
        self.assertIn("no es systemd", f[0]["detail"])


# ── desinstalar Arx hace que el gate olvide al vigía ─────────────────────────
class UninstallingForgetsTheWatch(_Gate):
    def setUp(self):
        super().setUp()
        self.unit = os.path.join(self.d, "arx-dnsearly.service")
        self.guard_unit = os.path.join(self.d, "arx.service")
        for p in (mock.patch.object(dnsearly, "UNIT_PATH", self.unit),
                  mock.patch.object(service, "UNIT_PATH", self.guard_unit),
                  mock.patch.object(dnsearly, "installed", INSTALLED)):
            p.start()
            self.addCleanup(p.stop)
        open(self.guard_unit, "w").close()
        open(self.unit, "w").close()
        self.k.permits = {}
        self.k._remember_dns_watch()
        self.assertTrue(self.k.dns_watch)
        os.unlink(self.unit)

    def test_only_with_what_uninstalling_asks_for(self):
        self.assertEqual(self.k._forget_dns_watch(), {"ok": False, "why": "protected"})
        self.assertTrue(self.k.dns_watch)
        self.k.unlocked_until = time.time() + 60             # la ventana de una cuenta
        open(self.unit, "w").close()
        self.assertEqual(self.k._forget_dns_watch(), {"ok": False, "why": "still_installed"})
        os.unlink(self.unit)
        self.assertEqual(self.k._forget_dns_watch(), {"ok": True})
        self.assertFalse(self.k.dns_watch)
        self.k._remember_dns_watch()
        self.assertFalse(self.k.dns_watch)                   # y no vuelve a recordarlo

    def test_with_protection_off_too(self):
        self.k.cfg = {"protect": {"enabled": False}}
        self.assertEqual(self.k._forget_dns_watch(), {"ok": True})

    def test_without_the_guards_unit_arx_is_gone_and_so_is_the_memory(self):
        os.unlink(self.guard_unit)
        self.k._remember_dns_watch()
        self.assertFalse(self.k.dns_watch)

    def test_nothing_is_missed_once_arx_is_not_installed(self):
        selfprotect._dns_known["gate"] = True
        out = dnsearly.findings()
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("high", "self_tamper")])   # Arx instalado: se avisa
        os.unlink(self.guard_unit)
        self.assertEqual(dnsearly.findings(), [])

    def test_the_uninstall_tells_the_gate_before_stopping_it(self):
        class Enough(Exception):
            """Lo que la desinstalación hace después de parar el gate no se prueba aquí."""
        order = []
        with mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": False}), \
                mock.patch.object(selfprotect, "remove_dropin", lambda: True), \
                mock.patch.object(service, "systemctl", lambda *a, **k: order.append(("systemctl",) + a) or
                                  mock.Mock(returncode=0)), \
                mock.patch.object(service, "_seal_extra", lambda paths, add: order.append(("seal", tuple(paths), add))), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: order.append(("gate", req.get("op"))) or
                                  {"ok": True}), \
                mock.patch.object(service, "_gate_holds_removal", lambda: False), \
                mock.patch.object(service, "DNSEARLY_UNIT_PATH", self.unit), \
                mock.patch.object(service.maintenance, "stop_all", side_effect=Enough):
            with self.assertRaises(Enough):
                service.uninstall()
        ops = [o for o in order if o[0] in ("gate", "systemctl")]
        forget = ops.index(("gate", "forget_dns_watch"))
        stop_gate = next(i for i, o in enumerate(ops) if o[0] == "systemctl" and "arx-gate" in o)
        stop_watch = next(i for i, o in enumerate(ops) if o[0] == "systemctl" and "arx-dnsearly" in o)
        self.assertLess(stop_watch, forget)
        self.assertLess(forget, stop_gate)
        self.assertIn(("seal", (self.unit,), False), order)


# ── R7 fuera de los módulos vigilados ────────────────────────────────────────
class WhatIsSetAsideIsCounted(unittest.TestCase):
    def setUp(self):
        vitals.reset()
        self.addCleanup(vitals.reset)

    def test_flowwatch(self):
        from arx.modules import execfanwatch, flowwatch
        before = vitals.silenced_status().get("total", 0)
        with mock.patch.object(execfanwatch, "shell_exec", side_effect=TypeError("x")):
            self.assertIsNone(flowwatch._shell_before(1, "/proc", 0.0))
        self.assertIn("flowwatch._shell_before", vitals.silenced_status()["where"])
        self.assertGreater(vitals.silenced_status()["total"], before)

    def test_quiesce_writes(self):
        with mock.patch.object(config, "locked", side_effect=TypeError("x")):
            config.quiesce_writes(0.0, [])
        self.assertIn("config.quiesce_writes", vitals.silenced_status()["where"])


if __name__ == "__main__":
    unittest.main()

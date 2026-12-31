"""0.1.2 · apagado: Arx sigue el apagado hasta el final.

  · el gate no entra en la transacción del apagado y lo sigue el apagado en su propio hilo (nunca en el que contesta a fanotify); mientras tanto no escribe en el
    disco; si el apagado se cancela, vuelve a escribir, arranca lo que el apagado paró y lo avisa; si sigue a medias
    SHUTDOWN_STUCK_S con PID 1 todavía systemd, arranca lo que paró (sin sus dependencias) y lo avisa; y lo retoma si
    él mismo vuelve a arrancar;
  · en el socket privado de systemd, quien contesta tiene que ser systemd: el extremo del otro lado es de PID 1 o, para
    quien no puede leer los descriptores de PID 1, es el socket que el gate comprobó;
  · PID 1 ya es systemd-shutdown se sabe también por su nombre;
  · una salida aceptada sale aunque no se pueda crear su hilo, y la del vigía cabe en su plazo desde el SIGTERM;
  · desinstalar Arx hace que el gate olvide al vigía."""
import contextlib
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
from _stopped import units_stopped  # noqa: E402
import _event_files  # noqa: E402
import _nohost  # noqa: E402

REAL = [("reboot.target", "start"), ("systemd-reboot.service", "start"), ("shutdown.target", "start")]
LINUX = sys.platform.startswith("linux")
INSTALLED = dnsearly.installed


class _Clean(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(_event_files.close)
        self.addCleanup(gate._rested.clear)
        self.addCleanup(gate._backlog.update, on=None)
        self.addCleanup(config._rest.update, on=False, held=None)
        self.addCleanup(sdbus._bus.update, vfs=None, foreign=None, changing=None)
        sdbus._bus.update(vfs=None, foreign=None, changing=None)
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
    def check(self, peer=77, held=True, vfs=(5, 9), published=None, unique=True, elsewhere=False, exact=None):
        s = mock.Mock()
        self.asked = []
        with mock.patch.object(sdbus, "_peer_inode", lambda sock, timeout=0: peer), \
                mock.patch.object(sdbus, "_pid1_holds", lambda ino, proc="/proc": held), \
                mock.patch.object(sdbus, "_pid1_exact", lambda sock: exact), \
                mock.patch.object(sdbus, "_vfs_of", lambda ino, timeout=0: vfs), \
                mock.patch.object(sdbus, "_unique_listener", lambda v, proc="/proc", timeout=0:
                                  self.asked.append(v) or unique), \
                mock.patch.object(sdbus, "_held_elsewhere", lambda ino, proc="/proc", deadline=None: elsewhere), \
                mock.patch.object(sdbus, "published", lambda path=None: published):
            return sdbus._check_peer(s)

    def test_the_exact_check_decides_when_it_can(self):
        """V1 (peerid): el número de inodo de /proc solo propone; el descriptor de PID 1, exacto, decide si se puede."""
        with self.assertRaises(sdbus.Foreign):
            self.check(held=True, exact=False)
        self.assertIsNone(self.check(held=True, exact=True))
        self.assertIsNone(self.check(held=True, exact=None), "sin con qué saberlo, lo de /proc")

    def test_one_of_pid_1s_sockets_is_systemd_and_its_identity_is_kept(self):
        self.assertIsNone(self.check())
        self.assertEqual(sdbus.verified(), (5, 9))
        self.assertIsNone(sdbus.foreign())
        self.assertEqual(self.asked, [(5, 9)])
        self.assertIsNone(self.check())                     # cada conexión nueva mira también su socket en escucha
        self.assertEqual(self.asked, [(5, 9)])

    def test_another_listener_with_that_name_is_not_systemd(self):
        """Una unidad .socket (con Accept=yes PID 1 guarda la conexión aceptada) escucha con el mismo nombre que el de
        systemd: dos con ese nombre, o el extremo entró por otro."""
        with self.assertRaises(sdbus.Foreign):
            self.check(unique=False)
        self.assertEqual(sdbus.foreign()["why"], "listener")
        self.assertIsNone(sdbus.verified())
        sdbus._bus["foreign"] = None
        with self.assertRaises(sdbus.Error) as ctx:
            self.check(unique=None)
        self.assertNotIsInstance(ctx.exception, sdbus.Foreign)

    def test_a_connection_that_another_process_also_holds_is_not_systemd(self):
        """FDSTORE=1: un servicio deja la conexión en el almacén de PID 1 y se queda la suya para contestar."""
        with self.assertRaises(sdbus.Foreign):
            self.check(elsewhere=True)
        self.assertEqual(sdbus.foreign()["why"], "held_elsewhere")
        sdbus._bus.update(foreign=None, vfs=(5, 9))         # también con la identidad ya conocida
        with self.assertRaises(sdbus.Foreign):
            self.check(elsewhere=True)
        sdbus._bus["foreign"] = None
        with self.assertRaises(sdbus.Error) as ctx:
            self.check(elsewhere=None)
        self.assertNotIsInstance(ctx.exception, sdbus.Foreign)

    def test_the_listener_has_to_be_the_only_one_with_that_name_among_pid_1s(self):
        P = sdbus.PRIVATE
        for listeners, mine, want in (
                ([(10, P, (5, 9))], {10}, True),
                ([(10, P, (5, 9)), (11, P, (6, 9))], {10, 11}, False),   # el movido y el nuevo, los dos de PID 1
                ([(10, P, (5, 9)), (11, P, (6, 9))], {10}, True),        # otro de un proceso cualquiera no cuenta
                ([(10, P, (6, 9))], {10}, False),                        # el extremo entró por otro fichero
                ([(10, "/run/otro", (5, 9))], {10}, None),               # ninguno con ese nombre: no se sabe
                (None, {10}, None), ([(10, P, (5, 9))], None, None)):
            with mock.patch.object(sdbus, "_listeners", lambda timeout=0, x=listeners: x), \
                    mock.patch.object(sdbus, "_pid1_sockets", lambda proc="/proc", x=mine: x):
                self.assertIs(sdbus._unique_listener((5, 9)), want, (listeners, mine))

    def test_who_else_holds_the_connection(self):
        proc = os.path.join(self.d, "proc")
        for pid, links in (("1", ["socket:[42]"]), ("200", ["/dev/null", "pipe:[3]"]), ("self", [])):
            os.makedirs(os.path.join(proc, pid, "fd"))
            for i, target in enumerate(links):
                os.symlink(target, os.path.join(proc, pid, "fd", str(i)))
        self.assertFalse(sdbus._held_elsewhere(42, proc))   # solo PID 1
        os.symlink("socket:[42]", os.path.join(proc, "200", "fd", "9"))
        self.assertTrue(sdbus._held_elsewhere(42, proc))
        with mock.patch.object(sdbus.os, "readlink", side_effect=PermissionError(13, "denied")):
            self.assertIsNone(sdbus._held_elsewhere(42, proc))

    def held_in_each_look(self, *looks, **kw):
        """Lo que se decide si cada mirada a los procesos encuentra eso; y las pausas que hizo."""
        looks, self.pauses = list(looks), []
        with mock.patch.object(sdbus, "_holders", lambda ino, proc="/proc": looks.pop(0) if looks[1:] else looks[0]), \
                mock.patch.object(sdbus.time, "sleep", self.pauses.append), \
                mock.patch.object(sdbus, "_is_pid1_itself", lambda pid: pid == "4194999"):
            return sdbus._held_elsewhere(42, **kw)

    def test_a_child_of_systemd_before_its_exec_does_not_count(self):
        """El hijo que lanza una unidad tiene los descriptores de PID 1 hasta el exec."""
        child, stays = {("4195000", "7"): True}, {("4195001", "7"): False}
        self.assertIs(self.held_in_each_look({}), False)
        self.assertEqual(self.pauses, [])
        self.assertIs(self.held_in_each_look(child, {}), False)
        self.assertEqual(self.pauses, [sdbus.HELD_AGAIN_S[0]])
        self.assertIs(self.held_in_each_look({("4194999", "7"): True}), False, "aún es systemd: la misma memoria")
        self.assertEqual(self.pauses, [])
        self.assertIsNone(self.held_in_each_look(child, None))
        self.assertIsNone(self.held_in_each_look(*({(str(4195000 + n), "7"): True} for n in range(9))),
                          "cada vez otro hijo de PID 1: no se sabe")
        self.assertFalse(selfprotect._may_run_systemctl())    # systemctl preguntaría por el mismo socket
        sdbus._bus["changing"] -= sdbus.CHANGING_KEEP_S + 1
        self.assertFalse(sdbus.unsettled())
        self.assertTrue(selfprotect._may_run_systemctl())
        for looks in ((child,), (stays,), (stays, {("4195002", "7"): False}, {("4195003", "7"): True})):
            self.assertIs(self.held_in_each_look(*looks), True, looks)
            self.assertEqual(self.pauses, list(sdbus.HELD_AGAIN_S))
        self.assertIs(self.held_in_each_look(child, {}, deadline=time.monotonic()), None, "sin tiempo para otra mirada")
        self.assertEqual(self.pauses, [])

    def test_whose_child_holds_the_connection(self):
        proc = os.path.join(self.d, "proc")
        for pid, parent in (("300", "1"), ("301", "300")):
            os.makedirs(os.path.join(proc, pid, "fd"))
            os.symlink("socket:[42]", os.path.join(proc, pid, "fd", "5"))
            with open(os.path.join(proc, pid, "stat"), "w", encoding="ascii") as f:
                f.write(f"{pid} (a) b) S {parent} " + " ".join(str(n) for n in range(5, 40)))
        self.assertEqual(sdbus._holders(42, proc), {("300", "22"): True, ("301", "22"): False})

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
                mock.patch.object(sdbus, "show", lambda *a, **k: None), \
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


class ItKeepsItsCheckedConnection(_Clean):
    def setUp(self):
        super().setUp()
        from test_0112_cuentas_sdbus import FakeSystemd
        self.path = os.path.join(self.d, "private")
        self.sd = FakeSystemd(self.path)
        self.addCleanup(self.sd.close)
        self.checked = []
        for p in (mock.patch.object(sdbus, "PRIVATE", self.path), mock.patch.object(sdbus, "BEGIN_PAUSE_S", 0.0),
                  mock.patch.object(sdbus, "TIMEOUT_S", 0.5), mock.patch.object(sdbus, "_peer_pid", lambda s: 1),
                  mock.patch.object(sdbus, "_check_peer", lambda s, deadline=None: self.checked.append(s.fileno())),
                  mock.patch.dict(sdbus._live, keep=None)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(sdbus.forget_connection)
        sdbus.forget_connection()
        sdbus.keep_open()

    def ask(self):
        self.assertEqual(sdbus.show("arx.service", ("ActiveState",), path=self.path), {"ActiveState": "active"})

    def test_who_does_not_say_it_leaves_nothing_open(self):
        sdbus._live["keep"] = None
        for n in (1, 2):
            self.ask()
            self.assertIsNone(sdbus._live["s"])
            self.assertEqual(len(self.checked), n)          # cada una, comprobada
        self.sd.first = [self.sd.message(3, [(4, ("s", "x.Error")), (5, ("u", 1))], "s", "no")]
        sdbus.show("arx.service", ("ActiveState",), path=self.path)
        self.assertIsNone(sdbus._live["s"])

    def test_a_child_of_who_keeps_it_does_not(self):
        with mock.patch.object(sdbus.os, "getpid", lambda: -1):
            self.ask()
            self.assertIsNone(sdbus._live["s"])

    def test_following_units_keeps_it(self):
        sdbus._live["keep"] = None
        with mock.patch.dict(sdbus._heard):
            sdbus.follow(("arx.service",))
            self.ask()
        self.assertIsNotNone(sdbus._live["s"])

    def test_it_is_closed_when_nobody_asks(self):
        self.ask()
        sdbus.rest()
        self.assertIsNotNone(sdbus._live["s"])
        before = sdbus.heard()
        sdbus._live["used"] -= sdbus.REST_S
        with sdbus._live_lock:                              # en uso: no se toca
            sdbus.rest()
        self.assertIsNotNone(sdbus._live["s"])
        sdbus.rest()
        self.assertIsNone(sdbus._live["s"])
        self.assertIsNot(sdbus.heard(), before)             # lo que hubiera en camino ya no llega
        self.ask()
        self.assertEqual(len(self.checked), 2)

    def test_it_is_checked_once_and_used_again(self):
        for _ in range(3):
            self.assertEqual(sdbus.show("arx.service", ("ActiveState",), path=self.path), {"ActiveState": "active"})
        self.assertEqual(len(self.checked), 1)              # una sola conexión, comprobada una vez
        sdbus.forget_connection()
        sdbus.show("arx.service", ("ActiveState",), path=self.path)
        self.assertEqual(len(self.checked), 2)

    def test_while_another_thread_uses_it_a_query_does_not_wait(self):
        """Quien decide una parada no espera a una consulta lenta de otro hilo: abre su propia conexión, comprobada."""
        sdbus.show("arx.service", ("ActiveState",), path=self.path)
        with sdbus._live_lock:
            t0 = time.monotonic()
            got = []
            th = threading.Thread(target=lambda: got.append(sdbus.show("arx.service", ("ActiveState",),
                                                                       path=self.path)))
            th.start()
            th.join(5)
            self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(got, [{"ActiveState": "active"}])
        self.assertEqual(len(self.checked), 2)              # la suya, también comprobada
        sdbus.show("arx.service", ("ActiveState",), path=self.path)
        self.assertEqual(len(self.checked), 2)              # y la de siempre sigue ahí

    def test_after_a_fork_the_child_does_not_use_it(self):
        sdbus.show("arx.service", ("ActiveState",), path=self.path)
        with mock.patch.object(sdbus.os, "getpid", lambda: -1):
            sdbus.show("arx.service", ("ActiveState",), path=self.path)
        self.assertEqual(len(self.checked), 2)

    def test_a_replaced_file_is_checked_again_and_said(self):
        """El fichero del socket ya no es el comprobado: otra conexión, comprobada; si contesta el mismo de antes por
        su conexión vieja y en el sitio hay otra cosa, aviso."""
        k = mock.Mock(bus_told=None, events=[])
        k._event = lambda action, **kw: k.events.append(action)
        sdbus._bus["vfs"] = (5, 9)
        with mock.patch.object(sdbus, "path_identity", lambda path=None: (6, 9)), \
                mock.patch.object(sdbus, "system_state", lambda path=None: None), \
                mock.patch.object(sdbus, "publish", lambda path=None: True):
            selfprotect.Keeper._follow_bus(k)
        self.assertEqual(k.events, ["self_systemd_bus"])
        self.assertEqual(sdbus.foreign()["why"], "path")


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

    def test_the_dump_finds_each_listener_with_its_name_and_file(self):
        path = os.path.join(self.d, "l")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(1)
        found = sdbus._listeners()
        self.assertIsNotNone(found)
        mine = [x for x in found if x[0] == os.fstat(srv.fileno()).st_ino]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0][1], path)
        self.assertEqual(mine[0][2][0], os.stat(path).st_ino)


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
        self.started, self.states, self.modes, self.stopped = [], {}, set(), []
        self.local_fs = True       # local-fs.target en marcha (None: la función de verdad, con lo que dé la prueba)
        self.start_ok = True
        self.k = selfprotect.Keeper({"protect": {"enabled": True}})

    def follow(self, jobs, state, now=None, units=None, ids=None, rescue=False):
        listed = None if jobs is None else [((ids or {}).get(u, i), u, k) for i, (u, k) in enumerate(jobs, 1)]
        states = units or {}
        with mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: None if jobs is None else
                               (listed if ids else jobs)), \
                mock.patch.object(sdbus, "system_state", lambda path=None: state), \
                mock.patch.object(sdbus, "start_unit", lambda unit, mode="replace", path=None:
                                  self.started.append(unit) or self.modes.add(mode) or self.start_ok), \
                mock.patch.object(sdbus, "stop_unit", lambda unit, mode="replace", path=None:
                                  self.stopped.append(unit) or self.start_ok), \
                mock.patch.object(selfprotect, "_unit_state",
                                  lambda u: "inactive" if states.get(u, "inactive") == "procs" else
                                  states.get(u, "inactive")), \
                mock.patch.object(selfprotect, "_unit_procs", lambda u: states.get(u) in ("procs", "deactivating")), \
                mock.patch.object(selfprotect, "rescue_mode", lambda: rescue), \
                (mock.patch.object(selfprotect, "local_fs_ready", lambda: self.local_fs) if self.local_fs is not None
                 else contextlib.nullcontext()):
            self.k._follow_shutdown(now)

    def events(self, action):
        return [e for e in self.k.events if e["action"] == action]

    def shutdown_op(self, pid=7, down=True, units=None):
        """El guardián (pid 7) o el vigía le dicen al gate que hay un apagado; el gate lo ve según `down`."""
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall(b'{"op": "shutdown"}\n')
        states = units or {}
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: pid), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_procs_of", lambda unit, root=None: [7] if unit == "arx.service" else []), \
                mock.patch.object(selfprotect, "shutting_down", lambda: down), \
                mock.patch.object(selfprotect, "_unit_state", lambda u: states.get(u, "inactive")), \
                mock.patch.object(selfprotect, "_unit_procs", lambda u: states.get(u) == "deactivating"), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False:
                                  [(i, u, k) for i, (u, k) in enumerate(REAL, 1)] if ids else REAL):
            self.k._handle(b)
        return json.loads(a.recv(65536).decode())

    def begin(self, at, ids=None):
        listed = [((ids or {}).get(u, i), u, k) for i, (u, k) in enumerate(REAL, 1)]
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "deactivating"}), \
                mock.patch.object(selfprotect, "shutting_down", lambda: True), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: listed if ids else REAL):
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
        self.assertFalse(k2.shutdown)                        # se decide en la primera vuelta, no al arrancar
        self.assertTrue(config.disk_resting())               # y hasta entonces el disco reposa
        self.k = k2
        with mock.patch.object(selfprotect, "shutting_down", lambda: True):
            self.follow(REAL, "stopping")
        self.assertTrue(k2.shutdown)                         # el apagado sigue: lo retoma
        self.assertTrue(config.disk_resting())

    def test_after_a_soft_reboot_its_mark_is_just_removed(self):
        """Un soft-reboot conserva /run (y su marca): si en la primera vuelta no hay apagado, la marca se borra sin
        ponerse en reposo y sin ningún aviso."""
        self.begin(time.monotonic())
        config._rest["on"] = False
        k2 = selfprotect.Keeper({"protect": {"enabled": True}})
        self.k = k2
        with mock.patch.object(selfprotect, "shutting_down", lambda: False):
            self.follow([], "starting")
        self.assertFalse(k2.shutdown)
        self.assertFalse(config.disk_resting())
        self.assertFalse(os.path.exists(self.mark))
        for _ in range(3):
            self.follow([], "running", units={"arx.service": "active"})
        self.assertEqual(k2.events, [])
        self.assertEqual(self.started, [])


class TheReturnAfterACancel(_Gate):
    def cancel(self, at=200.0, **kw):
        self.begin(100.0)
        self.follow([], "running", at, **kw)

    def test_what_was_still_leaving_comes_back_once_it_is_gone(self):
        self.cancel(units={"arx.service": "deactivating", "arx-dnsearly.service": "active"})
        self.assertEqual(self.started, [])                   # aún saliendo: se espera
        self.assertEqual(self.events("self_shutdown_cancelled"), [])
        self.follow([], "running", 200.0 + selfprotect.RETURN_FIRST_S, units={"arx-dnsearly.service": "active"})
        self.assertEqual(self.started, ["arx.service"])
        self.follow([], "running", 260.0, units={"arx.service": "active", "arx-dnsearly.service": "active"})
        ev = self.events("self_shutdown_cancelled")
        self.assertEqual(ev[0]["started"], ["arx.service"])   # lo que de verdad volvió
        f = selfprotect.findings(ev)
        self.assertIn("Arx ha vuelto (arx.service)", f[0]["detail"])
        self.assertEqual(self.modes, {"replace"})

    def test_a_start_that_fails_once_is_tried_again_with_a_growing_wait(self):
        self.start_ok = False
        self.cancel()
        self.assertEqual(self.started, ["arx.service", "arx-dnsearly.service"])
        times = [200.0]
        t = 200.0
        for _ in range(4):
            r = self.k.returning
            t = r["next"]
            self.follow([], "running", t - 0.1)              # antes de su hora, nada
            self.follow([], "running", t)
            times.append(t)
        gaps = [round(b - a, 1) for a, b in zip(times, times[1:])]
        self.assertEqual(gaps, [2.0, 4.0, 8.0, 16.0])
        self.assertEqual(len(self.started), 10)
        self.start_ok = True
        self.follow([], "running", self.k.returning["next"],
                    units={"arx.service": "active", "arx-dnsearly.service": "active"})
        self.assertEqual(self.events("self_shutdown_cancelled")[0]["started"], ["arx.service", "arx-dnsearly.service"])
        self.assertIsNone(self.k.returning)

    def test_what_does_not_come_back_is_said_in_high(self):
        self.cancel()
        t = 200.0
        while self.k.returning is not None:
            t = max(t + 1, self.k.returning["next"])
            self.follow([], "running", t, units={"arx-dnsearly.service": "active"})
        self.assertLessEqual(t - 200.0, selfprotect.RETURN_MAX_S + selfprotect.RETURN_STEP_MAX_S)
        ev = self.events("self_shutdown_return_missing")
        self.assertEqual((ev[0]["missing"], ev[0]["started"]), (["arx.service"], ["arx-dnsearly.service"]))
        f = selfprotect.findings(ev)
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("high", "self_tamper"))
        self.assertIn("parte de Arx no ha vuelto: arx.service", f[0]["detail"])
        self.assertEqual(self.events("self_shutdown_cancelled"), [])

    def test_cancelled_while_the_guard_decides_it_still_comes_back(self):
        """Cancelado entre lo que vio el guardián y lo que ve el gate: el guardián sale igual (systemd ya lo está
        parando) y el gate lo devuelve."""
        leaving = {"arx.service": "deactivating", "arx-dnsearly.service": "active"}
        reply = self.shutdown_op(down=False, units=leaving)
        self.assertEqual(reply, {"ok": False, "why": "not_shutting_down"})
        self.assertFalse(self.k.shutdown)
        self.assertFalse(config.disk_resting())
        self.assertEqual(self.k.returning["wanted"], ["arx.service"])
        self.assertEqual(self.started, [])                   # no en el hilo que contesta
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
        with mock.patch.object(selfprotect, "shutting_down", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: reply if req.get("op") == "shutdown" else {}):
            self.assertEqual(pol.decide(), "shutdown")
        now = time.monotonic()
        self.follow([], "running", now, units=leaving)
        self.assertEqual(self.started, [])                   # aún saliendo: se espera
        self.follow([], "running", now + selfprotect.RETURN_FIRST_S, units={"arx-dnsearly.service": "active"})
        self.assertEqual(self.started, ["arx.service"])
        self.follow([], "running", now + 60, units={"arx.service": "active", "arx-dnsearly.service": "active"})
        self.assertEqual(self.events("self_shutdown_cancelled")[0]["started"], ["arx.service"])
        self.assertIsNone(self.k.returning)

    def test_while_a_shutdown_is_on_nothing_is_started(self):
        """Devolviendo, nada se arranca mientras haya un apagado o no se pueda saber."""
        reply = self.shutdown_op(down=None, units={"arx.service": "deactivating", "arx-dnsearly.service": "active"})
        self.assertEqual(reply, {"ok": False, "why": "unknown"})
        now = time.monotonic()
        down = {"arx-dnsearly.service": "active"}
        self.follow(REAL, "stopping", now, units=down)
        self.follow(None, "running", now + 10, units=down)
        self.follow([("shutdown.target", "start")], "stopping", now + 20, units=down)
        self.assertEqual(self.started, [])
        self.follow([], "running", now + 40, units=down)
        self.assertEqual(self.started, ["arx.service"])

    def test_the_guard_told_of_a_shutdown_the_gate_follows_returns_nothing_now(self):
        reply = self.shutdown_op(down=True, units={"arx.service": "deactivating"})
        self.assertEqual(reply, {"ok": True})
        self.assertIsNone(self.k.returning)

    def test_with_nothing_to_bring_back_nothing_is_said(self):
        self.cancel(units={"arx.service": "active", "arx-dnsearly.service": "active"})
        self.follow([], "running", 400.0, units={"arx.service": "active", "arx-dnsearly.service": "active"})
        self.assertEqual(self.k.events, [])
        self.assertEqual(self.started, [])


class AShutdownHalfwayForTooLong(_Gate):
    def test_after_its_time_arx_watches_meanwhile_and_it_is_said(self):
        self.begin(100.0)
        self.k.shutdown_power = True
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S - 1)
        self.assertEqual(self.started, [])                   # aún dentro de sus 5 min
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1)
        self.assertEqual(self.started, ["arx.service", "arx-dnsearly.service"])
        self.assertEqual(self.modes, {"ignore-dependencies"})   # solo su trabajo: lo que se sigue parando no lo detiene
        self.assertFalse(self.k.shutdown_power)              # systemd ya no puede con el guardián
        self.assertTrue(config.disk_resting())               # y el gate sigue sin escribir: aún se puede desmontar todo
        ev = self.events("self_shutdown_stuck")
        self.assertEqual(len(ev), 1)
        f = selfprotect.findings(ev)
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")])
        self.assertEqual(f[0]["detail"], "un apagado lleva más de 5 min sin terminar; Arx vuelve a vigilar mientras "
                                         "tanto")
        self.assertEqual(f[0]["units"], ["arx.service", "arx-dnsearly.service"])
        # después, cada STUCK_RETRY_S, solo lo que siga parado (y sin repetir el aviso si no hubo que arrancar nada)
        t = 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1
        self.follow(REAL, "stopping", t + selfprotect.STUCK_RETRY_S - 1)
        self.assertEqual(len(self.started), 2)
        self.follow(REAL, "stopping", t + selfprotect.STUCK_RETRY_S + 1,
                    units={"arx.service": "active", "arx-dnsearly.service": "active"})
        self.assertEqual(len(self.started), 2)
        self.assertEqual(len(self.events("self_shutdown_stuck")), 1)
        self.follow(REAL, "stopping", t + 2 * selfprotect.STUCK_RETRY_S + 2, units={"arx.service": "active"})
        self.assertEqual(self.started[2:], ["arx-dnsearly.service"])   # el vigía, cuando su parada ya terminó
        self.assertEqual(len(self.events("self_shutdown_stuck")), 2)

    def test_if_nothing_had_to_start_it_does_not_say_arx_is_back(self):
        self.begin(100.0)
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1,
                    units={"arx.service": "active", "arx-dnsearly.service": "active"})
        f = selfprotect.findings(self.events("self_shutdown_stuck"))
        self.assertEqual(f[0]["detail"], "un apagado lleva más de 5 min sin terminar")

    def test_in_rescue_mode_nothing_is_started(self):
        self.begin(100.0)
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1, rescue=True)
        self.assertEqual(self.started, [])
        self.assertEqual(self.events("self_shutdown_stuck")[0]["started"], [])

    def test_the_rescue_mode_is_the_managers_or_its_targets(self):
        for state, units, want in (("maintenance", {}, True), ("stopping", {"rescue.target": "active"}, True),
                                   ("stopping", {"emergency.target": "activating"}, True), ("stopping", {}, False)):
            with mock.patch.object(sdbus, "system_state", lambda path=None, s=state: s), \
                    mock.patch.object(selfprotect, "_unit_state", lambda u, x=units: x.get(u, "inactive")):
                self.assertIs(selfprotect.rescue_mode(), want, (state, units))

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

    def test_once_given_up_as_stuck_it_no_longer_stops_the_guard_nor_the_dns_watch(self):
        self.begin(100.0)
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1)
        reply = self.shutdown_op()
        self.assertEqual(reply, {"ok": False, "why": "stuck"})
        self.assertFalse(self.k.shutdown_power)
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
        with mock.patch.object(selfprotect, "shutting_down", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: reply if req.get("op") == "shutdown" else {}):
            self.assertIsNone(pol.decide())
        status = self.shutdown_op(pid=99)                    # el vigía: le llega el estado, con «stuck»
        self.assertTrue(status["stuck"])
        with mock.patch.object(selfprotect, "shutting_down", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: status):
            self.assertIsNone(pol.decide())

    def test_new_shutdown_jobs_are_another_shutdown(self):
        self.begin(100.0)
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1)
        self.assertIsNotNone(self.k.stuck_at)
        new = {u: 100 + i for i, (u, _k) in enumerate(REAL)}
        self.follow(REAL, "stopping", 100.0 + selfprotect.SHUTDOWN_STUCK_S + 2, ids=new)
        self.assertIsNone(self.k.stuck_at)                   # otro apagado: desde el principio
        self.assertTrue(config.disk_resting())
        self.assertEqual(self.k.shutdown_jobs, frozenset(new.values()))
        with mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False:
                               [(new[u], u, k) for u, k in REAL] if ids else REAL):
            self.assertFalse(self.k._still_stuck())


class TheLateShutdownPhase(unittest.TestCase):
    """Con shutdown.target ya alcanzado no queda su trabajo, pero el gestor dice «stopping»: sigue siendo un apagado."""

    def test_stopping_counts_as_shutdown_target(self):
        late = [("reboot.target", "start"), ("systemd-reboot.service", "start"), ("final.target", "start")]
        for state, want in (("stopping", True), ("running", False), (None, False)):
            with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False), \
                    mock.patch.object(selfprotect, "systemd_jobs", lambda run=None, fresh=False: late), \
                    mock.patch.object(sdbus, "system_state", lambda path=None, s=state: s):
                self.assertIs(selfprotect.shutting_down(), want, state)
        self.assertFalse(selfprotect.shutdown_in([("final.target", "start")], stopping=True))   # sin el servicio, no


class TheTransitionsGoOneAtATime(_Gate):
    def test_the_shutdown_op_waits_for_a_transition_in_progress(self):
        done = threading.Event()
        with self.k.shutdown_lock:
            t = threading.Thread(target=lambda: (AShutdownHalfwayForTooLong.shutdown_op(self), done.set()))
            t.start()
            self.assertFalse(done.wait(0.3))
        self.assertTrue(done.wait(5))
        t.join(5)

    def test_an_event_waits_for_the_flush_that_ends_the_rest(self):
        path = os.path.join(self.d, "s", "ev.jsonl")
        done = threading.Event()
        with gate._rested_lock:
            t = threading.Thread(target=lambda: (gate._append_events([{"action": "y"}], path), done.set()))
            t.start()
            self.assertFalse(done.wait(0.3))
        self.assertTrue(done.wait(5))
        t.join(5)
        with open(path) as f:
            self.assertEqual([json.loads(x)["action"] for x in f], ["y"])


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
        _nohost.own_root(self)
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
                units_stopped(), \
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


# ── un código gastado con el disco en reposo no vuelve a valer ───────────────
class ACodeSpentWhileTheDiskRests(_Clean):
    def setUp(self):
        super().setUp()
        from arx import accounts
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d}),
                  mock.patch.object(selfprotect, "SHUTDOWN_MARK", os.path.join(self.d, "shutdown-seen"))):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(selfprotect.forget_identity)
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        with mock.patch.object(accounts, "_record", lambda *a, **k: None), \
                mock.patch.object(accounts, "_notify", lambda *a: None):
            _ok, _, self.secret, _seed = accounts.init_superadmin("mperez", "M", "una frase larga de verdad")
        self.cfg = {"protect": {"enabled": True}}

    def code(self):
        import base64

        from arx import totp
        return totp._code(base64.b32decode(self.secret), int(time.time() // totp.STEP_S))

    def ask(self, k, code):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall((json.dumps({"op": "authorize", "account": "mperez", "key": "una frase larga de verdad",
                               "code": code, "perm": "read"}) + "\n").encode())
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 4242), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True):
            k._handle(b)
        return json.loads(a.recv(65536).decode())

    def test_its_counter_is_written_at_once_and_after_a_restart_it_is_used(self):
        k = selfprotect.Keeper(self.cfg)
        code = self.code()
        config.disk_rest(True)
        self.assertTrue(self.ask(k, code)["ok"])
        config._rest["on"] = False
        k2 = selfprotect.Keeper(self.cfg)                    # tras un reinicio, del disco
        self.assertEqual(self.ask(k2, code).get("why"), "used")

    def test_if_the_state_cannot_be_written_now_no_code_is_taken(self):
        k = selfprotect.Keeper(self.cfg)
        code = self.code()
        config.disk_rest(True)
        with mock.patch.object(k, "_state_writable", lambda: False):
            self.assertEqual(self.ask(k, code), {"ok": False, "why": "shutting_down", "wait": 0})
        config._rest["on"] = False
        self.assertTrue(self.ask(k, code)["ok"])           # no se gastó


# ── el plazo de salida con el reloj del núcleo, intacto ──────────────────────
class TheExitAlarmIsLeftAlone(unittest.TestCase):
    @unittest.skipUnless(hasattr(signal, "setitimer"), "setitimer")
    def test_an_analysis_does_not_clear_it(self):
        from arx.modules import sandbox
        self.assertIn(signal.getsignal(signal.SIGALRM), (signal.SIG_DFL, None))
        signal.setitimer(signal.ITIMER_REAL, 1000.0)        # como _exit_deadline sin hilo
        try:
            with sandbox._time_budget(0.5):
                pass
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 900.0)
            self.assertIn(signal.getsignal(signal.SIGALRM), (signal.SIG_DFL, None))
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        with sandbox._time_budget(0.5):                     # sin él, el análisis tiene su presupuesto
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 0.0)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0.0)


# ── en el gate, de netlink solo sock_diag ────────────────────────────────────
def _bpf_run(prog: bytes, arch: int, nr: int, args=(0, 0, 0)) -> int:
    """Un intérprete mínimo del BPF clásico del filtro: lo que devuelve para esa llamada."""
    data = struct.pack("=iIQ6Q", nr, arch, 0, *(list(args) + [0] * (6 - len(args))))
    ins = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
    pc, acc = 0, 0
    while True:
        code, jt, jf, k = ins[pc]
        if code == 0x20:
            acc = struct.unpack_from("=I", data, k)[0]
            pc += 1
        elif code == 0x06:
            return k
        else:
            cond = {0x15: acc == k, 0x45: bool(acc & k), 0x35: acc >= k}[code]
            pc += 1 + (jt if cond else jf)


class OnlySockDiagForTheGate(unittest.TestCase):
    def test_a_netlink_socket_of_another_protocol_is_refused(self):
        allow, eperm = gate.SECCOMP_RET_ALLOW, gate.SECCOMP_RET_ERRNO | 1
        for abi in ("x86_64", "aarch64", "arm"):
            arch, _n, calls = gate.SECCOMP_ABIS[abi]
            prog = gate.seccomp_program(abi, netlink=gate.NETLINK_SOCK_DIAG)
            sock = calls["socket"]
            self.assertEqual(_bpf_run(prog, arch, sock, (16, 2, 4)), allow, abi)    # sock_diag
            self.assertEqual(_bpf_run(prog, arch, sock, (16, 2, 0)), eperm, abi)    # rtnetlink
            self.assertEqual(_bpf_run(prog, arch, sock, (16, 2, 12)), eperm, abi)   # netfilter
            self.assertEqual(_bpf_run(prog, arch, sock, (1, 1, 0)), allow, abi)     # AF_UNIX
            self.assertEqual(_bpf_run(prog, arch, calls["execve"]), eperm, abi)
            plain = gate.seccomp_program(abi)                                       # el del vigía: netlink entero
            self.assertEqual(_bpf_run(plain, arch, sock, (16, 2, 12)), allow, abi)
        self.assertEqual(gate.seccomp_program("i386", netlink=4), gate.seccomp_program("i386"))

    def test_the_gate_puts_it(self):
        seen = []
        with mock.patch.object(gate, "_no_core_dumps", lambda: None), \
                mock.patch.object(selfprotect, "prepare_gate", lambda: None), \
                mock.patch.object(gate, "_forbid_processes", lambda label=None: None), \
                mock.patch.dict(gate._seccomp_state, {"on": False}), \
                mock.patch.object(gate, "_seccomp_no_processes", lambda netlink=None: seen.append(netlink) or True):
            gate._barriers()
        self.assertEqual(seen, [gate.NETLINK_SOCK_DIAG])


# ── el guardián arrancado con un apagado sin terminar ────────────────────────
class TheGuardStartedDuringAShutdown(_Clean):
    def test_its_log_waits_while_the_disk_rests(self):
        from arx.modules import logchain
        path = os.path.join(self.d, "incidents.jsonl")
        before = list(logchain._queue)
        self.addCleanup(lambda: (logchain._queue.clear(), logchain._queue.extend(before)))
        config.disk_rest(True)
        self.assertEqual(logchain.record(path, {"kind": "x", "detail": "d"}), {"queued": True})
        self.assertIsNone(logchain.tick(path=path))       # la llave avanza cuando vuelva el disco
        self.assertFalse(os.path.exists(path))

    def test_it_says_so_without_the_disk(self):
        from arx import notify
        from arx.modules import guard, response
        recorded, sent = [], threading.Event()
        with mock.patch.object(response, "handle", lambda e, **kw: recorded.append(e) or {}), \
                mock.patch.object(notify, "send", lambda text, cfg=None, budget_s=None: sent.set() or {}), \
                mock.patch("builtins.print"):
            guard._pending_shutdown_notice({})
            self.assertTrue(sent.wait(5))
        self.assertEqual(recorded[0]["detail"], "un apagado lleva más de 5 min sin terminar; Arx vuelve a vigilar "
                                                "mientras tanto")

    def test_it_knows_from_what_will_end_the_shutdown(self):
        from arx.modules import guard
        late = [("reboot.target", "start"), ("systemd-reboot.service", "start"), ("final.target", "start")]
        for jobs, want in ((REAL, True), (late, True), ([], False), ([("shutdown.target", "start")], False),
                           (None, False)):
            with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False), \
                    mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False, j=jobs: j), \
                    mock.patch.object(sdbus, "system_state", lambda path=None: "stopping"):
                self.assertIs(guard.shutdown_pending(), want, jobs)

"""Revisión 0.1.2 · gatefix: el gate sale siempre limpio y nunca lanza sudo.

1. `arx protect on` dejaba la VM colgada (Debian 13, 6.12): al morir arx-gate, el núcleo soltaba sus grupos fanotify
   del descriptor más alto al más bajo y el de PERMISO, el más bajo, quedaba el último. El guardián recién arrancado
   abría /etc/shadow (retenido por el gate) con la marca de sistema de ficheros del grupo de notificación fijada:
   soltar ese grupo esperaba a una respuesta que ya nadie iba a dar (fsnotify_destroy_group, en D para siempre).
   Ahora el de permiso es el número más alto, SIGTERM suelta los grupos en orden con todo contestado, y lo del propio
   gate no espera a nadie. La parte del núcleo la prueban lab/gate-restart-lab.sh y lab/fanotify-order.py como root.
2. El gate lanzaba `sudo -n -l -U` cada 2 s y fallaba siempre: sin CAP_SETUID en la unidad, sudo no puede pasar a la
   cuenta con la que lee sudoers (setresuid(-1, 1, -1): EPERM). Ahora no lanza nada: quién administra según sudoers se
   lo dice el guardián por su socket, y la unidad sigue sin CAP_SETUID.
"""
import json
import os
import signal
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-gatefix-")
__import__("atexit").register(__import__("shutil").rmtree, _TMP, True)
# El estado y la configuración de este módulo, solo mientras corren sus pruebas (setUpModule y tearDownModule): unittest importa todos
# los módulos antes de correr ninguno, y lo puesto aquí al importar se quedaba para las pruebas de los demás
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import admins, gate, kcover, kguard, selfprotect  # noqa: E402


def _event(mask: int, efd: int, pid: int) -> bytes:
    return gate._EVENT.pack(gate._EVENT.size, gate.FANOTIFY_METADATA_VERSION, 0, gate._EVENT.size, mask, efd, pid)


def _devnull() -> int:
    return os.open(os.devnull, os.O_RDONLY)


class FakeLibc:
    """fanotify_init de mentira: cada grupo es un descriptor de verdad (/dev/null) y se anota qué clase se pidió."""

    def __init__(self, fail_perm: bool = False):
        self.inits: list[tuple[int, int]] = []   # (clase, fd)
        self.marks: list[tuple[int, int]] = []   # (fd, flags)
        self.fail_perm = fail_perm

    def fanotify_init(self, flags, _event_flags):
        if self.fail_perm and flags & gate.FAN_CLASS_CONTENT:
            return -1
        fd = _devnull()
        self.inits.append((flags & 0xC, fd))
        return fd

    def fanotify_mark(self, fd, flags, _mask, _dirfd, _path):
        self.marks.append((fd, flags))
        return 0


class OpenOrder(unittest.TestCase):
    def setUp(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="observe")
        self.g.libc = FakeLibc()
        self.addCleanup(self.g.release)

    def test_the_permission_group_is_opened_last_with_the_highest_number(self):
        """El núcleo suelta los descriptores de un proceso que muere del más alto al más bajo: el de permiso, el
        primero (contesta todo lo pendiente) y los de notificación después, sin nadie esperando por ellos."""
        self.g.open()
        classes = [c for c, _fd in self.g.libc.inits]
        self.assertEqual(classes, [gate.FAN_CLASS_NOTIF, gate.FAN_CLASS_NOTIF, gate.FAN_CLASS_CONTENT])
        self.assertGreater(self.g.fd, max(self.g.dirwatch_fd, self.g.bait_fd))

    def test_it_takes_the_fixed_high_slot(self):
        """Segunda pasada: en el número más alto que deja RLIMIT_NOFILE (≤ 1023, por select), por encima de todo lo
        que el gate abra después, no solo de los dos de notificación."""
        self.g.open()
        self.assertEqual(self.g.fd, gate.high_fd_slot())
        self.assertLessEqual(gate.high_fd_slot(), 1023)
        self.assertEqual(self.g.failed, [])
        later = _devnull()   # lo que se abre después queda por debajo
        self.addCleanup(os.close, later)
        self.assertLess(later, self.g.fd)

    def test_a_taken_slot_is_never_stolen_and_it_is_said(self):
        hi = _devnull()
        self.addCleanup(os.close, hi)
        taken = _devnull()
        self.addCleanup(os.close, taken)
        fd, why = gate._place_high(_devnull(), [hi], slot=taken)
        self.addCleanup(os.close, fd)
        self.assertGreater(fd, hi)          # por encima de los de notificación igualmente
        self.assertIn("taken", why)
        os.fstat(taken)                     # y el que estaba ahí sigue abierto

    def test_a_slot_beyond_the_limit_is_said_and_the_order_kept(self):
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        lo = _devnull()
        hi = _devnull()
        self.addCleanup(os.close, hi)
        os.close(lo)                        # un hueco por debajo: lo recibiría el siguiente descriptor
        fd, why = gate._place_high(_devnull(), [hi], slot=soft + 10)
        self.addCleanup(os.close, fd)
        self.assertGreater(fd, hi)
        self.assertIn("F_DUPFD", why)

    def test_without_a_permission_group_nothing_is_left_open(self):
        self.g.libc = FakeLibc(fail_perm=True)
        with self.assertRaises(OSError):
            self.g.open()
        self.assertEqual((self.g.fd, self.g.dirwatch_fd, self.g.bait_fd), (-1, -1, -1))
        for _cls, fd in self.g.libc.inits:
            with self.assertRaises(OSError):
                os.fstat(fd)


class Release(unittest.TestCase):
    """Soltar los grupos: el de permiso primero, sin marcas, contestando todo lo que esperaba en su cola."""

    def setUp(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="prevent")
        self.g.libc = FakeLibc()
        self.mine, self.kernel = socket.socketpair()   # el grupo: el gate lee eventos y escribe respuestas
        self.addCleanup(self.kernel.close)
        self.g.fd = os.dup(self.mine.fileno())
        self.mine.close()
        self.g.dirwatch_fd, self.g.bait_fd = _devnull(), _devnull()

    def test_pending_permissions_are_allowed_then_the_permission_group_goes_first(self):
        efds = [_devnull() for _ in range(3)]
        self.kernel.sendall(_event(gate.FAN_OPEN_PERM, efds[0], 4242) + _event(gate.FAN_OPEN_EXEC_PERM, efds[1], 4243)
                            + _event(gate.FAN_CLOSE_WRITE, efds[2], 4244))
        perm, notif = self.g.fd, (self.g.dirwatch_fd, self.g.bait_fd)
        closed = []
        real_close = os.close

        def close(fd):
            if fd in (perm, *notif):
                closed.append(fd)
            real_close(fd)
        with mock.patch.object(gate.os, "close", close):
            self.g.release()
        data = self.kernel.recv(4096)
        got = [struct.unpack_from("=iI", data, i) for i in range(0, len(data), 8)]
        self.assertEqual(got, [(efds[0], gate.FAN_ALLOW), (efds[1], gate.FAN_ALLOW)])   # la notificación no se contesta
        self.assertEqual(closed[0], perm)
        self.assertEqual(sorted(closed[1:]), sorted(notif))
        flushes = [flags for fd, flags in self.g.libc.marks if fd == perm]
        self.assertEqual(flushes, [gate.FAN_MARK_FLUSH, gate.FAN_MARK_FLUSH | gate.FAN_MARK_MOUNT,
                                   gate.FAN_MARK_FLUSH | gate.FAN_MARK_FILESYSTEM])
        for efd in efds:   # cada fd de evento, cerrado
            with self.assertRaises(OSError):
                os.fstat(efd)
        self.assertEqual((self.g.fd, self.g.dirwatch_fd, self.g.bait_fd), (-1, -1, -1))
        self.g.release()   # dos veces no rompe nada

    def test_an_empty_queue_never_blocks(self):
        t = threading.Thread(target=self.g.release)
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive())


class OwnAccesses(unittest.TestCase):
    def setUp(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="prevent")
        self.mine, self.kernel = socket.socketpair()
        self.addCleanup(self.mine.close)
        self.addCleanup(self.kernel.close)
        self.g.fd = self.mine.fileno()

    def test_what_the_gate_itself_opens_is_allowed_without_judging_it(self):
        efd = _devnull()
        self.kernel.sendall(_event(gate.FAN_OPEN_PERM, efd, os.getpid()))
        with mock.patch.object(self.g, "handle_file", side_effect=AssertionError("juzgado")), \
                mock.patch.object(self.g, "handle", side_effect=AssertionError("juzgado")):
            self.g.loop_once()
        data = self.kernel.recv(4096)
        self.assertEqual(struct.unpack("=iI", data[:8]), (efd, gate.FAN_ALLOW))


class StopSignal(unittest.TestCase):
    def test_sigterm_ends_the_loop_and_wakes_its_select(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="observe")
        old_term, old_int = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
        old_wake = signal.set_wakeup_fd(-1)
        signal.set_wakeup_fd(old_wake)

        def restore():
            signal.signal(signal.SIGTERM, old_term)
            signal.signal(signal.SIGINT, old_int)
            signal.set_wakeup_fd(old_wake)
            if g.wake_fd >= 0:
                os.close(g.wake_fd)
        self.addCleanup(restore)
        gate._stop_on_signals(g)
        self.assertGreaterEqual(g.wake_fd, 0)
        os.kill(os.getpid(), signal.SIGTERM)
        self.assertEqual(g.stop_signal, signal.SIGTERM)
        self.assertFalse(g.stop.is_set())            # R7a: el manejador solo la apunta
        self.assertTrue(gate._take_stop_signal(g))   # y el bucle (o el vigía) la hace g.stop
        import select
        r, _, _ = select.select([g.wake_fd], [], [], 2)
        self.assertEqual(r, [g.wake_fd])

    def test_the_unit_waits_little_for_a_clean_stop(self):
        u = gate.unit_text("/usr/bin/arx")
        self.assertIn("TimeoutStopSec=15s", u)
        self.assertIn("WatchdogSignal=SIGKILL", u)   # congelado, sin volcado de memoria: el núcleo lo suelta ya
        # lo que impide a sudo leer sudoers dentro del gate sigue así: el arreglo no lo afloja
        self.assertIn("NoNewPrivileges=true", u)
        caps = next(line for line in u.splitlines() if line.startswith("CapabilityBoundingSet="))
        self.assertNotIn("CAP_SETUID", caps)
        self.assertNotIn("CAP_SETGID", caps)


class StopWatch(unittest.TestCase):
    """El vigía, ya pedido parar: si el bucle no empieza a soltar los grupos, o soltarlos no acaba, suelta él el de
    permiso (retire: el núcleo contesta todo) y sale."""

    def setUp(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="observe")
        self.g.fd = _devnull()
        self.addCleanup(lambda: os.close(self.g.fd) if self.g.fd >= 0 else None)
        for name, v in (("STOP_BUDGET_S", 0.2), ("RELEASE_BUDGET_S", 0.2), ("STOP_TOTAL_S", 0.6)):
            p = mock.patch.object(gate, name, v)
            p.start()
            self.addCleanup(p.stop)
        from arx.modules import fanfd
        self.retired = []
        p = mock.patch.object(fanfd, "retire", self.retired.append)
        p.start()
        self.addCleanup(p.stop)
        self.exits = []

    def test_a_release_that_finishes_is_left_alone(self):
        self.g.stop.set()
        self.g.release_begun.set()
        self.g.released.set()
        self.g.finished.set()
        self.assertTrue(gate._watch_stop(self.g, exit_=self.exits.append))
        self.assertEqual((self.retired, self.exits), ([], []))

    def test_what_comes_after_the_release_is_watched_too(self):
        """Revisión de tmpleak (T1): soltados los grupos, nadie vigilaba la espera al escritor ni lo último que se
        escribe; colgados, systemd mataba con SIGKILL y la unidad quedaba «failed». Ahora el vigía sale a los
        STOP_TOTAL_S de pedir parar, sin tocar el grupo (ya está suelto): con 0 si lo pidió una señal."""
        import time
        self.g.stop_signal = signal.SIGTERM
        self.g.stop.set()
        self.g.release_begun.set()
        self.g.released.set()
        t0 = time.monotonic()
        self.assertFalse(gate._watch_stop(self.g, exit_=self.exits.append))
        took = time.monotonic() - t0
        self.assertEqual((self.retired, self.exits), ([], [0]))
        self.assertGreater(took, 0.4)
        self.assertLess(took, 2.0)

    def test_a_service_that_finishes_in_time_is_left_alone(self):
        import threading as _t
        self.g.stop.set()
        self.g.release_begun.set()
        self.g.released.set()
        _t.Timer(0.2, self.g.finished.set).start()
        self.assertTrue(gate._watch_stop(self.g, exit_=self.exits.append))
        self.assertEqual((self.retired, self.exits), ([], []))

    def test_a_loop_that_never_gets_to_release(self):
        self.assertFalse(gate._watch_stop(self.g, exit_=self.exits.append))
        self.assertEqual((self.retired, self.exits), ([self.g.fd], [4]))

    def test_a_stop_asked_by_a_signal_is_not_a_failure(self):
        """Revisión de gatefix2: con SIGTERM (systemctl stop) sale con 0; con 4 solo si nadie pidió parar."""
        self.g.stop_signal = signal.SIGTERM
        self.assertFalse(gate._watch_stop(self.g, exit_=self.exits.append))
        self.assertEqual(self.exits, [0])

    def test_a_release_that_hangs(self):
        self.g.release_begun.set()
        self.g.releasing, fd = self.g.fd, self.g.fd
        self.g.fd = -1                      # release ya lo quitó de g.fd
        self.assertFalse(gate._watch_stop(self.g, exit_=self.exits.append))
        self.assertEqual((self.retired, self.exits), ([fd], [4]))
        self.g.fd = fd

    def test_release_marks_both_moments(self):
        self.g.release()
        self.assertTrue(self.g.release_begun.is_set() and self.g.released.is_set())
        self.assertEqual(self.g.releasing, -1)


@unittest.skipUnless(sys.platform.startswith("linux"), "run_service solo arranca en Linux")
class ServiceOrder(unittest.TestCase):
    """Segunda pasada: el try/finally empieza justo tras open() (un error al arrancar también suelta los grupos en
    orden) y las marcas de PERMISO van lo último antes del bucle (nadie espera al gate mientras arranca lo demás)."""

    def run_service(self, keeper_fails=False):
        calls = []

        def rec(name, ret=None):
            def f(*a, **k):
                calls.append(name)
                return ret
            return f

        class Keeper:
            def __init__(self, *a, **k):
                if keeper_fails:
                    raise RuntimeError("boom")
                calls.append("keeper")
                self.extra_fds = None

            serve = rec("keeper.serve")
            start_follow = rec("keeper.start_follow")
            sync = rec("keeper.sync")
            poll = rec("keeper.poll", [])
            close = rec("keeper.close")

        def loop_once(g):
            calls.append("loop_once")
            g.stop.set()
        from arx.modules import provenance
        def release(g):
            calls.append("release")
            g.release_begun.set()
            g.released.set()
        # el vigía de verdad corre en su hilo: sin release real saldría del proceso (os._exit) a los 2 s
        watched = []
        patches = [mock.patch.object(gate, "_libc", lambda: None),
                   mock.patch.object(gate, "_watch_stop", lambda g, exit_=None: watched.append(g) or True),
                   mock.patch.object(gate.Gate, "open", rec("open")),
                   mock.patch.object(gate.Gate, "release", release),
                   mock.patch.object(gate.Gate, "mark_files", rec("mark_files", 0)),
                   mock.patch.object(gate.Gate, "mark_canaries", rec("mark_canaries", 0)),
                   mock.patch.object(gate.Gate, "mark_zones", rec("mark_zones", 0)),
                   mock.patch.object(gate.Gate, "mark_data", rec("mark_data", 0)),
                   mock.patch.object(gate.Gate, "bpf_sync", rec("bpf_sync")),
                   mock.patch.object(gate.Gate, "brake_sync", rec("brake_sync")),
                   mock.patch.object(gate.Gate, "bpf_poll", rec("bpf_poll")),
                   mock.patch.object(gate.Gate, "loop_once", loop_once),
                   mock.patch.object(selfprotect, "Keeper", Keeper),
                   # el de verdad deja un hilo para toda la vida del gate: aquí seguiría vivo toda la suite, creando
                   # el directorio de estado de la prueba que tocara y con la caché de unidades puesta para todas
                   mock.patch.object(selfprotect, "start_unit_cache", rec("units")),
                   mock.patch.object(selfprotect, "gate_places", rec("places")),
                   mock.patch.object(selfprotect, "wait_places", lambda: True),
                   mock.patch.object(provenance, "system_root", lambda: ""),
                   mock.patch.object(gate, "_sd_notify", lambda m: calls.append(m)),
                   mock.patch.object(gate, "_stop_on_signals", rec("signals")),
                   mock.patch.object(gate, "_no_core_dumps", rec("no_core")),
                   mock.patch.object(gate, "_forbid_processes", rec("no_processes")),
                   # gatefix4: el filtro seccomp no se quita nunca: en el proceso de la suite, jamás
                   mock.patch.object(gate, "_seccomp_no_processes", lambda netlink=None: rec("seccomp")() or True),
                   mock.patch.object(gate, "_save_status", lambda g: None),
                   mock.patch.object(gate, "_append_events", lambda *a, **k: None),
                   mock.patch.object(gate, "effective_mode", lambda cfg=None: "observe"),
                   mock.patch.object(gate.sys, "setswitchinterval", lambda v: None)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        try:
            gate.run_service({"gate": {"mode": "observe"}})
        except RuntimeError:
            pass
        return calls

    def test_permission_marks_go_last_before_the_loop(self):
        calls = self.run_service()
        for early in ("mark_data", "keeper.sync", "signals"):
            self.assertLess(calls.index(early), calls.index("mark_files"), (early, calls))
        self.assertLess(calls.index("mark_zones"), calls.index("READY=1"))
        self.assertLess(calls.index("READY=1"), calls.index("loop_once"))
        self.assertEqual(calls[calls.index("loop_once") + 2], "release")   # tras la vuelta (bpf_poll), lo primero

    def test_the_writer_is_done_when_the_service_returns(self):
        """El escritor esperaba hasta un minuto a despertar y escribía después: en la suite, en el directorio de estado
        de otra prueba (la CI dejó su temporal a medio borrar); en el servicio, con el proceso ya saliendo."""
        import threading
        self.run_service()
        self.assertEqual([t.name for t in threading.enumerate() if t.name == "arx-gate-writer" and t.is_alive()], [])

    def test_nothing_of_the_gate_outlives_these_tests(self):
        """El hilo de la caché de unidades sobrevivía a estas pruebas: la CI encontró, minutos después, el directorio
        de estado de otra prueba vuelto a crear a mitad de su borrado."""
        import threading
        before = set(threading.enumerate())
        self.run_service(keeper_fails=True)
        self.run_service()
        left = [t for t in threading.enumerate() if t not in before]
        for t in left:
            t.join(5)             # el vigía acaba solo en cuanto el gate para
        self.assertEqual([t.name for t in left if t.is_alive()], [])
        self.assertFalse(selfprotect._unit_cache["on"])

    def test_a_failure_while_starting_still_releases(self):
        calls = self.run_service(keeper_fails=True)
        self.assertIn("release", calls)
        self.assertNotIn("mark_files", calls)       # ninguna apertura retenida sin quien la conteste


class NoSudoInTheGate(unittest.TestCase):
    """El gate no lanza `sudo -n -l -U` (fallaba siempre, cada 2 s): lo de sudoers lo dice el guardián."""

    def setUp(self):
        admins.invalidate()
        self.addCleanup(admins.invalidate)
        self.root = tempfile.mkdtemp(dir=_TMP)
        for uid in (1000, 1001):
            os.makedirs(os.path.join(self.root, "user.slice", f"user-{uid}.slice"))
        p = mock.patch.object(admins.subprocess, "run", side_effect=AssertionError("el gate lanzó un proceso"))
        p.start()
        self.addCleanup(p.stop)

    def test_without_sudo_only_what_is_certain(self):
        with mock.patch.object(admins, "_by_groups", lambda name, gid: True):
            self.assertIs(admins.account_is_admin("ana", 1000, use_sudo=False), True)
        admins.invalidate()
        with mock.patch.object(admins, "_by_groups", lambda name, gid: False), \
                mock.patch.object(admins, "_by_doas", lambda name, groups: None):
            self.assertIsNone(admins.account_is_admin("luis", 1001, use_sudo=False))   # solo sudo lo sabría

    def users(self, groups=False, doas=None, known=(1000, 1001)):
        """pwd con las cuentas `known` (u1000, u1001; su grupo principal, el mismo número) y lo que digan sus grupos y
        doas."""
        import pwd
        import types

        def by_uid(uid):
            if uid not in known:
                raise KeyError(uid)
            return types.SimpleNamespace(pw_name=f"u{uid}", pw_uid=uid, pw_gid=uid)

        def by_name(name):
            return by_uid(int(name[1:])) if name[1:].isdigit() else (_ for _ in ()).throw(KeyError(name))
        for target in (mock.patch.object(pwd, "getpwuid", by_uid), mock.patch.object(pwd, "getpwnam", by_name),
                       mock.patch.object(admins, "_by_groups", lambda name, gid: groups(name) if callable(groups)
                                         else groups),
                       mock.patch.object(admins, "_by_doas", lambda name, gs: doas),
                       mock.patch.object(admins, "_group_names", lambda name, gid: set())):
            target.start()
            self.addCleanup(target.stop)

    def test_from_the_first_session_an_account_without_administration_is_known(self):
        """a081e14 (6.12 arm64, recién instalado): las primeras sesiones de una cuenta sin administración salían «sin
        saberse» (su carga de BPF solo se apuntaba) hasta que hablaba el guardián. El gate lo sabe por sí solo."""
        self.users(groups=lambda name: name == "u1000")
        acc = kguard.Accounts(cgroup_root=self.root, local_only=True)
        admins_, nonadmins, _ = acc.refresh()
        self.assertEqual((set(admins_), nonadmins), ({1000}, {1001}))
        acc.tell([1001], [])                           # sudoers se lo da: el guardián lo dice, y manda
        self.assertEqual(set(acc.refresh()[0]), {1000, 1001})

    def test_the_guard_side_still_waits_for_sudo(self):
        self.users()
        with mock.patch.object(admins, "_ask_later"):
            acc = kguard.Accounts(cgroup_root=self.root)
            self.assertEqual(acc.refresh()[:2], ({}, set()))   # allí sudo contesta (en segundo plano)

    def test_the_local_verdict(self):
        self.users(groups=None)                        # NSS no da sus grupos: el /etc/group local
        path = os.path.join(self.root, "group")
        with open(path, "w") as f:
            f.write("root:x:0:\nsudo:x:27:u1000\nwheel:x:10:\nstaff:x:50:u1001\nadmin:x:1001:\n")
        with mock.patch.object(admins, "GROUP_FILE", path):
            self.assertTrue(admins.local_verdict(1000))
            self.assertTrue(admins.local_verdict(1001))    # su grupo principal es «admin»
            with open(path, "w") as f:
                f.write("sudo:x:27:\n")
            self.assertFalse(admins.local_verdict(1001))
        self.assertTrue(admins.local_verdict(0))
        self.assertFalse(admins.local_verdict(4242))   # sin nombre: ningún grupo local la hace administrar
        self.assertFalse(admins._in_local_admin_group("u1000", 1000, os.path.join(self.root, "nada")))
        admins.invalidate()
        self.users(groups=False, doas=True)
        self.assertTrue(admins.local_verdict(1001))    # doas
        self.users(groups=False, doas=None)
        self.assertFalse(admins.local_verdict(1001))

    def test_a_local_verdict_that_fails_stays_unknown_and_is_said(self):
        self.users()
        with mock.patch.object(admins, "local_verdict", side_effect=OSError(5, "x")), \
                mock.patch.object(kguard.vitals if hasattr(kguard, "vitals") else __import__("arx.modules.vitals",
                                  fromlist=["x"]), "swallowed") as sw:
            acc = kguard.Accounts(cgroup_root=self.root, local_only=True)
            self.assertEqual(acc.refresh()[:2], ({}, set()))
        self.assertEqual(sw.call_args[0][0], "kguard._local_verdict")

    def test_the_gate_accounts_never_ask_sudo_and_never_poll(self):
        calls = []

        def judge(uid, sig=None, block=True, use_sudo=True):
            calls.append((uid, block, use_sudo))
            return None
        with mock.patch.object(kguard, "_account_is_admin", judge):
            acc = kguard.Accounts(cgroup_root=self.root, local_only=True)
            acc.judge = judge
            acc.refresh()
            with mock.patch.object(kguard.time, "monotonic", lambda: 10 ** 9):   # mucho después: nada por tiempo
                acc.refresh()
                acc.refresh()
        self.assertEqual(sorted(calls), [(1000, True, False), (1001, True, False)])

    def test_the_guard_verdicts_rule_and_arrive_on_the_next_round(self):
        acc = kguard.Accounts(cgroup_root=self.root, judge=lambda uid: None, local_only=True)
        self.assertEqual(acc.refresh()[:2], ({}, set()))
        self.assertTrue(acc.tell([1000], [1001, 0, -5, True, "x", 2 ** 32]))
        self.assertFalse(acc.tell([1000], [1001]))   # lo mismo otra vez: nada nuevo
        admins_, nonadmins, changed = acc.refresh()
        self.assertTrue(changed)
        self.assertEqual(set(admins_), {1000})
        self.assertEqual(nonadmins, {1001})            # ni root, ni uids que no lo son
        self.assertFalse(acc.refresh()[2])
        acc.tell([1000, 1001], [])                     # el guardián cambia de opinión (una regla nueva en sudoers)
        self.assertEqual((set(acc.refresh()[0]), acc.refresh()[1]), ({1000, 1001}, set()))

    def test_what_is_certain_here_beats_a_no_from_the_guard(self):
        """Segunda pasada: un «no administra» del guardián puede ser de antes de un cambio de grupos; lo inmediato de
        aquí que dice «administra» manda (nunca se niega a quien quizá administra)."""
        acc = kguard.Accounts(cgroup_root=self.root, judge=lambda uid: True if uid == 1000 else None, local_only=True)
        acc.tell([], [1000, 1001])
        admins_, nonadmins, _ = acc.refresh()
        self.assertEqual((set(admins_), nonadmins), ({1000}, {1001}))

    def test_the_guard_verdicts_expire_without_news(self):
        now = [1000.0]
        with mock.patch.object(kguard.time, "monotonic", lambda: now[0]):
            acc = kguard.Accounts(cgroup_root=self.root, judge=lambda uid: None, local_only=True)
            acc.tell([1000], [1001])
            self.assertEqual(acc.refresh()[1], {1001})
            now[0] += kguard.TOLD_TTL_S - 10
            acc.tell([1000], [1001])                   # lo mismo otra vez: sigue vivo
            now[0] += kguard.TOLD_TTL_S - 10
            self.assertEqual(acc.refresh()[1], {1001})
            now[0] += 20                               # ya sin noticias más de TOLD_TTL_S
            admins_, nonadmins, changed = acc.refresh()
        self.assertTrue(changed)
        self.assertEqual((admins_, nonadmins, acc.told), ({}, set(), {}))

    def test_a_verdict_in_both_lists_is_admin(self):
        acc = kguard.Accounts(cgroup_root=self.root, judge=lambda uid: None, local_only=True)
        acc.tell([1001], [1001])
        self.assertEqual(set(acc.refresh()[0]), {1001})

    def test_the_guard_side_keeps_asking_unknowns(self):
        """En el guardián (no local_only) lo desconocido se vuelve a mirar: allí sudo sí contesta (en segundo plano)."""
        n = []
        acc = kguard.Accounts(cgroup_root=self.root, judge=lambda uid: n.append(uid))
        acc.refresh()
        with mock.patch.object(kguard.time, "monotonic", lambda: 10 ** 9):
            acc.refresh()
        self.assertEqual(len(n), 4)


class GuardToGate(unittest.TestCase):
    def setUp(self):
        self.st = dict(kcover._state)
        self.addCleanup(lambda: (kcover._state.clear(), kcover._state.update(self.st)))

    def test_the_guard_sends_who_administers(self):
        sent = []
        kcover._state.update(admins={0, 1000}, nonadmins={1001}, sent=None, sent_at=None)
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: sent.append(req) or {"ok": True}), \
                mock.patch.object(kcover, "_state", kcover._state):
            from arx.modules import privwatch
            with mock.patch.object(privwatch, "kernel_state", lambda: {"sessions": [], "marked": [], "fcaps": []}):
                kcover._send_state(100.0)
                kcover._send_state(101.0)      # sin cambios y antes del minuto: no se repite
                kcover._state["nonadmins"] = {1001, 1002}
                kcover._send_state(102.0)      # cambió: va al momento
        self.assertEqual(len(sent), 2)
        self.assertEqual((sent[0]["admins"], sent[0]["nonadmins"]), ([1000], [1001]))
        self.assertEqual(sent[1]["nonadmins"], [1001, 1002])

    def test_nothing_about_accounts_before_they_are_computed(self):
        sent = []
        kcover._state.update(admins=None, nonadmins=None, sent=None, sent_at=None)
        from arx.modules import privwatch
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: sent.append(req) or {"ok": True}), \
                mock.patch.object(privwatch, "kernel_state", lambda: {"sessions": [], "marked": [], "fcaps": []}):
            kcover._send_state(100.0)
        self.assertNotIn("admins", sent[0])

    def _keeper(self):
        k = selfprotect.Keeper({})
        told = []

        class Acc:
            known = {1000: True, 1001: False, 1002: None}
            told = {1000: True, 1001: False}

            def tell(self, a, n):
                told.append((a, n))
        k.accounts = Acc()

        class Maps:
            def set_sessions(self, ids):
                pass

            def set_marked(self, tgids):
                pass

            def set_fcaps(self, keys):
                pass
        k.maps = Maps()
        return k, told

    def _ask(self, k, req: bytes, peer: int):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        t = threading.Thread(target=b.sendall, args=(req,))   # más de lo que cabe en el búfer: a la vez que se lee
        t.start()
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: peer), \
                mock.patch.object(selfprotect, "_procs_of", lambda unit, root=None: [77] if unit == "arx.service"
                                  else []):
            k._handle(a)
        t.join(5)
        return b.recv(65536)

    def test_only_the_guard_can_say_who_administers(self):
        import json
        k, told = self._keeper()
        req = (json.dumps({"op": "kcover_state", "sessions": [], "marked": [], "fcaps": [], "admins": [1000],
                           "nonadmins": [1001]}) + "\n").encode()
        self._ask(k, req, peer=77)
        self.assertEqual(told, [([1000], [1001])])
        reply = json.loads(self._ask(k, req, peer=999))   # otro proceso de root: no; recibe solo el estado
        self.assertEqual(len(told), 1)
        self.assertEqual(reply["kcover_accounts"], {"admins": 1, "nonadmins": 1, "unknown": 1, "from_guard": 2})

    def test_a_trickling_client_gets_a_total_deadline(self):
        """Segunda pasada: el plazo es de la petición entera, no de cada trozo."""
        import time as _t
        k, told = self._keeper()
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        stop = threading.Event()

        def trickle():
            while not stop.is_set():
                try:
                    b.send(b" ")
                except OSError:
                    return
                stop.wait(0.1)
        t = threading.Thread(target=trickle)
        t.start()
        self.addCleanup(lambda: (stop.set(), t.join(2)))
        t0 = _t.monotonic()
        with mock.patch.object(selfprotect, "REQUEST_DEADLINE_S", 0.5), \
                mock.patch.object(selfprotect, "_peer_pid", lambda c: 999):
            k._handle(a)
        self.assertLess(_t.monotonic() - t0, 2.0)
        self.assertEqual(told, [])

    def test_the_guard_state_fits_even_when_large(self):
        """Antes se leían 4 KiB: con cientos de pids escalados o de cuentas, la petición llegaba cortada."""
        import json
        k, told = self._keeper()
        req = (json.dumps({"op": "kcover_state", "sessions": [], "marked": list(range(1, 4000)), "fcaps": [],
                           "admins": list(range(1000, 3000)), "nonadmins": []}) + "\n").encode()
        self.assertGreater(len(req), 4096)
        self._ask(k, req, peer=77)
        self.assertEqual(len(told), 1)
        self.assertEqual(len(told[0][0]), 2000)


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


if __name__ == "__main__":
    unittest.main()


def _rescue_module():
    import importlib.util
    path = os.path.join(os.path.dirname(__file__), "..", "packaging", "gate-rescue.py")
    spec = importlib.util.spec_from_file_location("gate_rescue_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.LOG = os.path.join(_TMP, "gate-upgrade.jsonl")
    return mod


class GateRescue(unittest.TestCase):
    """Segunda pasada: actualizar desde un gate anterior a 0.1.2 (packaging/gate-rescue.py, en el preinst y el %pre).
    La parte del núcleo (A con pidfd_getfd, B de verdad) la prueba lab/fanotify-order.py como root."""

    def setUp(self):
        self.gr = _rescue_module()
        self.t = [0.0]
        self.killed = []
        self.gone = [False]

    def clock(self):
        self.t[0] += 0.05
        return self.t[0]

    def patch(self, **kw):
        for name, value in kw.items():
            p = mock.patch.object(self.gr, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_a_gate_with_an_arx_set_is_left_to_systemctl(self):
        """Lab de gatestop (reinstalar con permiso): con el gate de 0.1.2 guardado por su conjunto, leer su pila, lo que
        abre o su memoria se negaba y se apuntaba como 181 intentos de trazar a Arx. Ese gate no hace falta rescatarlo:
        sale 1 sin tocarlo (quien llama lo para con systemctl)."""
        touched = []
        res = {"exited": True, "how": "A", "killed": [], "allowed": 0, "spared": 0}
        self.patch(main_pid=lambda: 4321, rescue=lambda pid, stop: touched.append(pid) or res,
                   has_arx_set=lambda: True, _stop=lambda no_block=False: None, log=lambda *a, **kw: None)
        with mock.patch.object(self.gr.sys, "platform", "linux"):
            self.assertEqual(self.gr.main([]), 1)
        self.assertEqual(touched, [])
        self.patch(has_arx_set=lambda: False)
        with mock.patch.object(self.gr.sys, "platform", "linux"):
            self.gr.main([])
        self.assertEqual(touched, [4321], "un gate de antes, como siempre")

    def test_has_arx_set_looks_at_the_pins(self):
        with mock.patch("glob.glob", lambda pat: ["/sys/fs/bpf/arx-sec-7"] if pat == self.gr.SET_GLOB else []):
            self.assertTrue(self.gr.has_arx_set())
        with mock.patch("glob.glob", lambda pat: []):
            self.assertFalse(self.gr.has_arx_set())

    def kill(self, pid, tid, start, switches):
        self.killed.append((pid, tid, start))
        self.gone[0] = True
        return True

    GATE_M = {"ino": {(1, 10): 0x10000}, "sb": {}, "mnt": {}}
    OTHER_M = {"ino": {(1, 20): 0x10000}, "sb": {}, "mnt": {}}
    FILES = {"gate": {"file": (1, 10), "parent": (1, 2), "mnt": 5, "exec": False},
             "other": {"file": (1, 20), "parent": (1, 2), "mnt": 5, "exec": False},
             "unknown": {"uncertain": True}}

    def b_path(self, waiters, verdicts=None, inits=(), others=True, other_unknown=False, rounds_until_gone=None,
               ambiguous_s=30.0, late=(), switches=None, gate_ok=True):
        """La vía B con un gate retenido en fsnotify_destroy_group y estas tareas esperando; `verdicts`: pid → lo que
        abre según las marcas («gate», «other», «unknown»); `late`: las que solo aparecen después del primer barrido."""
        verdicts = verdicts or {}
        loops, sweeps = [0], [0]

        def exited(pid, start=None):
            loops[0] += 1
            return self.gone[0] or (rounds_until_gone is not None and loops[0] > rounds_until_gone)

        def waiting(skip):
            sweeps[0] += 1
            return {(w, w): {"pid": w, "tid": w} for w in waiters if w not in skip
                    and (w not in late or sweeps[0] > 2)}
        self.patch(perm_fd=lambda pid: 3 if pid == 777 else None, start_of=lambda pid: 1, tasks=lambda pid: [pid],
                   exited=exited, stack=lambda pid, tid: ["fsnotify_destroy_group", "fanotify_release"],
                   process_marks=lambda pid: (self.GATE_M, True, gate_ok),
                   other_groups=lambda skip: (self.OTHER_M, others, other_unknown),
                   fanotify_waiters=waiting,
                   target_of=lambda pid, tid: self.FILES.get(verdicts.get(pid), {"uncertain": True}),
                   ctx_switches=(switches or (lambda pid, tid: 7)),
                   container_init=lambda pid: pid in inits,
                   _kthread=lambda pid: False, _who=lambda pid: {"pid": pid, "comm": "sudo", "cgroup": "/x"})
        with mock.patch.object(self.gr.time, "sleep", lambda s: None):
            return self.gr.rescue(777, lambda: None, use_getfd=False, kill=self.kill, now=self.clock, stuck_s=1.0,
                                  ambiguous_s=ambiguous_s, exit_s=90)

    def test_b_kills_who_waits_for_the_old_gate_and_logs_only_comm_pid_cgroup(self):
        me = os.getpid()
        res = self.b_path([4242, me], verdicts={4242: "gate", me: "gate"})
        self.assertEqual(res["how"], "B")
        self.assertTrue(res["exited"])
        self.assertEqual(self.killed, [(4242, 4242, 1)])          # nunca este proceso ni sus padres
        with open(self.gr.LOG) as f:
            rec = [json.loads(line) for line in f if '"killed_waiter"' in line][-1]
        self.assertEqual({k for k in rec if k not in ("at", "msg", "action")}, {"pid", "comm", "cgroup", "why"})

    def test_b_never_kills_who_waits_for_another_product(self):
        """Revisión: fapolicyd, un antivirus en acceso… que tarda en contestar; quien le espera fija la marca del gate
        un rato, pero no lo retiene: nunca se le mata."""
        res = self.b_path([4242], verdicts={4242: "other"}, rounds_until_gone=3000)
        self.assertEqual(self.killed, [])
        self.assertEqual(res["spared"], 1)

    def test_an_unreadable_other_group_is_never_no_other_group(self):
        """Comprobación final: un error leyendo /proc de otro producto (EACCES, EPERM) era «no hay otro grupo» y
        llevaba al atajo de 1 s. Ahora es «no se sabe»: 30 s como poco."""
        killed_at = []

        def kill(pid, tid, start, switches):
            killed_at.append(self.t[0])
            self.gone[0] = True
            return True
        self.kill = kill
        self.b_path([4242], verdicts={4242: "unknown"}, others=False, other_unknown=True)
        self.assertEqual(len(killed_at), 1)
        self.assertGreaterEqual(killed_at[0], 30.0)

    def test_b_waits_much_longer_when_it_cannot_say_who_is_waited_for(self):
        killed_at = []

        def kill(pid, tid, start, switches):
            killed_at.append(self.t[0])
            self.gone[0] = True
            return True
        self.kill = kill
        self.b_path([4242], verdicts={4242: "unknown"}, ambiguous_s=30.0)
        self.assertGreaterEqual(killed_at[0], 30.0)

    def test_without_other_permission_groups_anyone_waiting_waits_for_the_gate(self):
        self.b_path([4242], verdicts={4242: "unknown"}, others=False)
        self.assertEqual([k[0] for k in self.killed], [4242])
        self.assertLess(self.t[0], 10)

    def test_only_who_already_waited_when_the_gate_got_stuck(self):
        """Comprobación final (5): candidatos, solo los del primer barrido (+100 ms) tras verlo retenido."""
        self.b_path([4243, 4242], verdicts={4242: "gate", 4243: "gate"}, late=(4243,))
        self.assertEqual([k[0] for k in self.killed], [4242])

    def test_a_task_that_woke_up_is_another_wait(self):
        """Comprobación final (4): si cambian sus cambios de contexto voluntarios, despertó: deja de ser candidata."""
        n = [0]

        def switches(pid, tid):
            n[0] += 1
            return n[0]
        self.b_path([4242], verdicts={4242: "gate"}, switches=switches, rounds_until_gone=200)
        self.assertEqual(self.killed, [])

    def test_a_container_init_only_with_certainty(self):
        self.b_path([4242], verdicts={4242: "unknown"}, inits=(4242,), rounds_until_gone=3000)
        self.assertEqual(self.killed, [])
        self.gone[0] = False
        self.b_path([4243], verdicts={4243: "gate"}, inits=(4243,))
        self.assertEqual([k[0] for k in self.killed], [4243])

    def test_b_never_kills_while_the_gate_just_passes_through_destroy(self):
        seen = []

        def stack(pid, tid):
            seen.append(1)
            return ["fsnotify_destroy_group"] if len(seen) == 1 else ["do_exit"]
        self.patch(perm_fd=lambda pid: None, start_of=lambda pid: 1, tasks=lambda pid: [pid],
                   exited=lambda pid, start=None: len(seen) >= 3, stack=stack,
                   process_marks=lambda pid: (self.GATE_M, True, True),
                   other_groups=lambda skip: (self.OTHER_M, False, False),
                   fanotify_waiters=lambda skip: {(4242, 4242): {"pid": 4242, "tid": 4242}},
                   target_of=lambda pid, tid: {"uncertain": True}, ctx_switches=lambda pid, tid: 1,
                   container_init=lambda pid: False,
                   _kthread=lambda pid: False, _who=lambda pid: {"pid": pid, "comm": "x", "cgroup": ""})
        with mock.patch.object(self.gr.time, "sleep", lambda s: None):
            res = self.gr.rescue(777, lambda: None, kill=self.kill, now=self.clock, stuck_s=1.0)
        self.assertTrue(res["exited"])
        self.assertEqual(self.killed, [])

    def test_the_marks_of_a_group_come_from_its_whole_fdinfo(self):
        text = ("pos:\t0\nflags:\t02\nmnt_id:\t20\nino:\t401\n"
                "fanotify flags:5 event-flags:8000\n"
                "fanotify ino:4029e sdev:fe00001 mflags:0 mask:10000 ignored_mask:0 fhandle-bytes:8 fhandle-type:1 "
                "f_handle:9e020400\n"
                "fanotify ino:1b sdev:24 mflags:0 mask:8040000 ignored_mask:0\n"
                "fanotify sdev:36 mflags:0 mask:40000 ignored_mask:0\n"
                "fanotify mnt_id:1f mflags:0 mask:10000 ignored_mask:0\n")
        m = self.gr.parse_marks(text)
        self.assertEqual(m, {"ino": {(0xfe00001, 0x4029e): 0x10000, (0x24, 0x1b): 0x8040000},
                             "sb": {0x36: 0x40000}, "mnt": {0x1f: 0x10000}})
        with self.assertRaises(self.gr.Unknown):          # una línea cortada no se da por buena
            self.gr.parse_marks("fanotify flags:5\nfanotify ino:4029e sdev:fe0")
        hit = self.gr._hits
        self.assertTrue(hit({"file": (0xfe00001, 0x4029e), "parent": None, "mnt": 1, "exec": False}, m))
        # una carpeta de las zonas (exec, con EVENT_ON_CHILD): ejecutar algo dentro sí, leerlo no
        self.assertTrue(hit({"file": (0x24, 5), "parent": (0x24, 0x1b), "mnt": 1, "exec": True}, m))
        self.assertFalse(hit({"file": (0x24, 5), "parent": (0x24, 0x1b), "mnt": 1, "exec": False}, m))
        self.assertFalse(hit({"file": (0x36, 5), "parent": None, "mnt": 1, "exec": False}, m))  # sb solo de exec
        self.assertTrue(hit({"file": (0x99, 5), "parent": None, "mnt": 0x1f, "exec": False}, m))
        v, gate = self.gr.verdict, (m, True)
        none, some, unknown = (m, False, False), (self.gr._empty_marks(), True, False), (m, False, True)
        t = {"file": (0xfe00001, 0x4029e), "parent": None, "mnt": 1, "exec": False}
        self.assertEqual(v({"uncertain": True}, gate, none), "gate")   # sin otros grupos, seguro: solo el gate
        self.assertEqual(v({"uncertain": True}, gate, some), "maybe")
        self.assertEqual(v(t, gate, some), "gate")
        self.assertEqual(v(t, gate, unknown), "maybe")                   # ilegible: nunca el atajo
        self.assertEqual(v(dict(t, exec=True), gate, some), "maybe")     # ejecutar, con otro grupo
        self.assertEqual(v(t, (m, False), some), "maybe")                # las marcas del gate, ilegibles
        self.assertEqual(v({"file": (9, 9), "parent": None, "mnt": 1, "exec": False}, gate, some), "other")

    def test_only_fanotify_groups_count_not_paths_that_say_fanotify(self):
        links = {"3": "anon_inode:[fanotify]", "6": "/mnt/arx-fanotify-order/secret"}
        infos = {"3": "fanotify flags:5 event-flags:8000\n"}
        self.patch(_listdir=lambda path: list(links), _read_all=lambda path: infos.get(path.rsplit("/", 1)[1]))
        with mock.patch.object(self.gr.os, "readlink", lambda path: links[path.rsplit("/", 1)[1]]):
            self.assertEqual([(fd, fl) for fd, fl, _ in self.gr.fanotify_groups(1)], [(3, 5)])

    def test_errors_reading_proc_are_unknown_never_nothing(self):
        def boom(path):
            raise PermissionError(13, "denied")
        with mock.patch.object(self.gr.os, "listdir", boom):
            marks, any_perm, unknown = self.gr.other_groups(set())
        self.assertTrue(unknown)
        self.assertEqual(self.gr._read_all("/nonexistent/arx-gatefix"), None)   # ya no está: no es un error

    def test_a_pid_taken_by_another_process_counts_as_exited(self):
        self.patch(start_of=lambda pid: 99, tasks=lambda pid: [pid], task_state=lambda pid, tid: "S")
        self.assertTrue(self.gr.exited(777, start=1))
        self.assertFalse(self.gr.exited(777, start=99))

    def test_no_gate_running_just_stops_the_unit(self):
        stops = []
        self.patch(main_pid=lambda: 0, _stop=lambda no_block=True: stops.append(no_block))
        with mock.patch.object(self.gr.sys, "platform", "linux"):
            self.assertEqual(self.gr.main(), 0)
        self.assertEqual(stops, [False])

    def test_the_packages_carry_it_and_fall_back_to_a_plain_stop(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "packaging", "build-deb.sh")) as f:
            deb = f.read()
        pre = deb.split('cat > "$PKG/DEBIAN/preinst" <<\'EOF\'\n', 1)[1].split("\nEOF\n", 1)[0]
        self.assertEqual(pre.count("@ARX_GATE_RESCUE@\n"), 1)
        self.assertIn('dpkg --compare-versions "$2" lt 0.1.2', pre)
        self.assertIn("systemctl stop arx-gate.service", pre.split("@ARX_GATE_RESCUE@", 1)[1])
        self.assertIn('packaging/gate-rescue.py"', deb)
        with open(os.path.join(root, "packaging", "build-rpm.sh")) as f:
            rpm = f.read()
        self.assertIn("$GATE_RESCUE_B64\nARXRESCUE\n", rpm)
        self.assertIn("rpm.vercmp('\\$OLD', '0.1.2')", rpm)

    @unittest.skipUnless(sys.platform.startswith("linux") and __import__("shutil").which("python3"),
                         "el preinst de verdad, en Linux")
    def test_the_real_preinst_runs_the_helper_only_from_before_0_1_2(self):
        import base64
        import shutil
        import subprocess
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "packaging", "build-deb.sh")) as f:
            pre = f.read().split('cat > "$PKG/DEBIAN/preinst" <<\'EOF\'\n', 1)[1].split("\nEOF\n", 1)[0] + "\n"
        with open(os.path.join(root, "packaging", "gate-rescue.py"), "rb") as f:
            pre = pre.replace("@ARX_GATE_RESCUE@\n", base64.encodebytes(f.read()).decode())
        d = tempfile.mkdtemp(dir=_TMP)
        self.addCleanup(shutil.rmtree, d, True)
        pre = pre.replace("@ARX_DEB_VERSION@", "0.1.2").replace("/run/", d + "/run/").replace("/etc/", d + "/etc/")
        os.makedirs(os.path.join(d, "run", "systemd", "system"))
        os.makedirs(os.path.join(d, "bin"))
        with open(os.path.join(d, "bin", "systemctl"), "w") as f:
            f.write('#!/bin/sh\necho "$*" >> "%s/calls"\ncase "$*" in *ActiveState*) echo inactive ;; esac\n'
                    'exit 0\n' % d)
        with open(os.path.join(d, "bin", "dpkg"), "w") as f:   # 0.1.1.1 < 0.1.2; 0.1.2 no
            f.write('#!/bin/sh\n[ "$2" = 0.1.1.1 ] && [ "$3" = lt ] && exit 0\nexit 1\n')
        for n in ("systemctl", "dpkg"):
            os.chmod(os.path.join(d, "bin", n), 0o755)
        with open(os.path.join(d, "preinst"), "w") as f:
            f.write(pre)
        env = {"PATH": d + "/bin:/usr/bin:/bin"}
        for old, helper in (("0.1.1.1", True), ("0.1.2", False)):
            if os.path.exists(os.path.join(d, "calls")):
                os.unlink(os.path.join(d, "calls"))
            r = subprocess.run(["/bin/sh", os.path.join(d, "preinst"), "upgrade", old], env=env,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(d, "calls")) as f:
                calls = f.read().splitlines()
            self.assertEqual("show -p MainPID --value arx-gate.service" in calls, helper, (old, calls))
            self.assertIn("stop arx-gate.service", calls)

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
os.environ["ARX_STATE_DIR"] = os.path.join(_TMP, "state")
os.environ["ARX_CONFIG_DIR"] = os.path.join(_TMP, "cfg")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate  # noqa: E402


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

    def test_a_lower_hole_does_not_put_it_below(self):
        lo = _devnull()
        hi = _devnull()
        try:
            os.close(lo)   # un hueco por debajo: lo recibiría el siguiente descriptor
            moved = gate._above(_devnull(), [hi])
            self.addCleanup(os.close, moved)
            self.assertGreater(moved, hi)
        finally:
            os.close(hi)

    def test_without_a_permission_group_nothing_is_left_open(self):
        self.g.libc = FakeLibc(fail_perm=True)
        with self.assertRaises(OSError):
            self.g.open()
        self.assertEqual((self.g.fd, self.g.dirwatch_fd, self.g.bait_fd), (-1, -1, -1))
        for _cls, fd in self.g.libc.inits:
            with self.assertRaises(OSError):
                os.fstat(fd)


class Release(unittest.TestCase):
    """Soltar los grupos: el de permiso primero, sin marcas, con «permitir» a todo lo que esperaba en su cola."""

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
        self.assertTrue(g.stop.wait(2))
        import select
        r, _, _ = select.select([g.wake_fd], [], [], 2)
        self.assertEqual(r, [g.wake_fd])

    def test_the_unit_waits_little_for_a_clean_stop(self):
        u = gate.unit_text("/usr/bin/arx")
        self.assertIn("TimeoutStopSec=15s", u)
        # lo que impide a sudo leer sudoers dentro del gate sigue así: el arreglo no lo afloja
        self.assertIn("NoNewPrivileges=true", u)
        caps = next(line for line in u.splitlines() if line.startswith("CapabilityBoundingSet="))
        self.assertNotIn("CAP_SETUID", caps)
        self.assertNotIn("CAP_SETGID", caps)


if __name__ == "__main__":
    unittest.main()

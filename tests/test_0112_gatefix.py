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


if __name__ == "__main__":
    unittest.main()

"""0.0.9.1 · señales por pidfd: un PID reutilizado nunca recibe la señal.

`os.kill(pid, sig)` va a quien tenga ese número AHORA; entre decidir y enviar, el proceso puede haber muerto y su número
haberse dado a otro. `procsig` abre un pidfd (que es de ESE proceso), comprueba después la identidad y manda por el
descriptor. Aquí, `procsig` con un kernel simulado (para forzar la carrera, que en uno real no se puede) y, donde hay
pidfd de verdad, con procesos reales.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import procsig  # noqa: E402


class FakeKernel:
    """Un kernel con pidfd: los números se reutilizan, un pidfd es de un proceso concreto y los registros dicen qué pasó."""

    def __init__(self):
        self.procs = {}      # pid → {"birth", "exe", "uid", "alive", "reaped"}
        self.fds = {}        # fd → el proceso (objeto) al que se refiere
        self.log = []        # ("open", pid) · ("signal", pid, sig) · ("kill", pid, sig) · ("identity", pid)
        self.next_fd = 100
        self.open_error = None
        self.send_error = None

    def spawn(self, pid, birth=1000, exe="/usr/bin/bad", uid=0):
        self.procs[pid] = {"pid": pid, "birth": birth, "exe": exe, "uid": uid, "alive": True, "reaped": False}
        return self.procs[pid]

    def die(self, pid, reuse_as=None):
        """Muere y se recoge; si `reuse_as`, otro proceso hereda el número."""
        self.procs[pid]["alive"], self.procs[pid]["reaped"] = False, True
        if reuse_as:
            self.procs[pid] = {"pid": pid, "alive": True, "reaped": False, **reuse_as}

    # lo que el módulo llama
    def pidfd_open(self, pid, flags=0):
        self.log.append(("open", pid))
        if self.open_error:
            raise OSError(self.open_error, os.strerror(self.open_error))
        proc = self.procs.get(pid)
        if not proc or not proc["alive"]:
            raise ProcessLookupError(errno.ESRCH, "no such process")
        fd = self.next_fd
        self.next_fd += 1
        self.fds[fd] = proc
        return fd

    def pidfd_send_signal(self, fd, sig, siginfo=None, flags=0):
        proc = self.fds[fd]
        self.log.append(("signal", proc["pid"], sig, proc["birth"]))
        if self.send_error:
            raise OSError(self.send_error, os.strerror(self.send_error))
        if proc["reaped"]:
            raise ProcessLookupError(errno.ESRCH, "no such process")

    def kill(self, pid, sig):
        self.log.append(("kill", pid, sig))
        proc = self.procs.get(pid)
        if not proc or not proc["alive"]:
            raise ProcessLookupError(errno.ESRCH, "no such process")

    def close(self, fd):
        self.log.append(("close", fd))
        self.fds.pop(fd, None)

    # la identidad por /proc
    def birth_of(self, pid):
        self.log.append(("identity", pid))
        p = self.procs.get(pid)
        return p["birth"] if p and p["alive"] else None

    def exe_of(self, pid):
        p = self.procs.get(pid)
        return p["exe"] if p and p["alive"] else None

    def uid_of(self, pid):
        p = self.procs.get(pid)
        return p["uid"] if p and p["alive"] else None

    def signals(self, kind="signal"):
        return [e for e in self.log if e[0] == kind]


class KernelCase(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.k = FakeKernel()
        self.real_close = os.close
        os.environ.pop("ARX_PIDFD", None)
        procsig._unsupported["reason"] = None
        self.addCleanup(procsig._unsupported.update, reason=None)
        for obj, name, value in ((os, "pidfd_open", self.k.pidfd_open), (signal, "pidfd_send_signal", self.k.pidfd_send_signal),
                                 (os, "kill", self.k.kill), (os, "close", self.k.close),
                                 (procsig, "birth_of", self.k.birth_of), (procsig, "exe_of", self.k.exe_of),
                                 (procsig, "uid_of", self.k.uid_of)):
            patch = mock.patch.object(obj, name, value, create=True)
            patch.start()
            self.addCleanup(patch.stop)


class PidfdPathTests(KernelCase):

    def test_the_signal_goes_through_the_descriptor_and_never_by_pid(self):
        self.k.spawn(4242)
        with procsig.acquire(4242, birth=1000) as p:
            self.assertEqual(p.mode, "pidfd")
            self.assertTrue(p.send(signal.SIGSTOP))
        self.assertEqual(self.k.signals("kill"), [])
        self.assertEqual([e[2] for e in self.k.signals() if e[2] != 0], [signal.SIGSTOP])

    def test_a_stop_and_a_kill_in_a_row_reach_the_same_process_even_if_the_number_is_reused_between_them(self):
        self.k.spawn(4242, birth=1000)
        p = procsig.acquire(4242, birth=1000)
        self.assertTrue(p.send(signal.SIGSTOP))
        self.k.die(4242, reuse_as={"birth": 2000, "exe": "/usr/sbin/sshd", "uid": 0})  # un proceso inocente hereda el pid
        self.assertFalse(p.send(signal.SIGKILL))  # el pidfd es del primero: ESRCH, no el inocente
        p.close()
        self.assertEqual(self.k.signals("kill"), [])
        self.assertEqual([e for e in self.k.signals() if e[3] == 2000], [])  # al inocente no le llegó nada

    def test_the_number_already_belongs_to_another_process_when_it_is_opened(self):
        """Se decidió sobre el proceso de nacimiento 1000; cuando se abre, el número ya es de otro (2000)."""
        self.k.spawn(4242, birth=2000, exe="/usr/sbin/sshd")
        self.assertIsNone(procsig.acquire(4242, birth=1000))
        self.assertEqual([e for e in self.k.signals() if e[2] != 0], [])
        self.assertEqual(self.k.fds, {})  # y no deja el descriptor abierto

    def test_identity_by_executable_and_by_account(self):
        self.k.spawn(10, exe="/usr/bin/bad", uid=1001)
        self.assertIsNone(procsig.acquire(10, exe="/usr/bin/other"))
        self.assertIsNone(procsig.acquire(10, uid=0))
        p = procsig.acquire(10, exe="/usr/bin/bad", uid=1001)
        self.assertIsNotNone(p)
        p.close()

    def test_the_descriptor_is_opened_before_the_identity_is_read(self):
        """Al revés (leer y luego abrir) dejaría la ventana que el pidfd viene a cerrar."""
        self.k.spawn(4242)
        procsig.acquire(4242, birth=1000).close()
        kinds = [e[0] for e in self.k.log]
        self.assertLess(kinds.index("open"), kinds.index("identity"))

    def test_a_process_reaped_between_opening_and_checking_is_not_trusted(self):
        """Si el proceso del pidfd ya se recogió, la identidad leída puede ser de quien heredó el número."""
        self.k.spawn(4242, birth=1000)
        real = self.k.birth_of

        def reaped_then_reused(pid):
            self.k.die(4242, reuse_as={"birth": 1000, "exe": "/usr/bin/bad", "uid": 0})  # incluso con la misma «identidad»
            return real(pid)
        with mock.patch.object(procsig, "birth_of", reaped_then_reused):
            self.assertIsNone(procsig.acquire(4242, birth=1000))
        self.assertEqual(self.k.fds, {})

    def test_a_process_that_no_longer_exists(self):
        self.assertIsNone(procsig.acquire(777, birth=1))
        self.assertIsNone(procsig.acquire(777, exe="/usr/bin/x"))
        self.assertEqual(self.k.signals("kill"), [])

    def test_a_zombie_is_harmless_and_still_signalable(self):
        self.k.spawn(4242)
        with procsig.acquire(4242, birth=1000) as p:
            self.assertTrue(p.send(signal.SIGKILL))

    def test_a_signal_the_kernel_refuses_is_false_not_an_exception(self):
        self.k.spawn(4242)
        with procsig.acquire(4242, birth=1000) as p:
            self.k.send_error = errno.EPERM
            self.assertFalse(p.send(signal.SIGSTOP))

    def test_nothing_is_signalled_for_pid_1_or_things_that_are_not_pids(self):
        for bad in (1, 0, -5, True, "4242", None, 4242.0):
            self.assertIsNone(procsig.acquire(bad), bad)
        self.assertEqual(self.k.log, [])

    def test_the_descriptor_is_closed_once(self):
        self.k.spawn(4242)
        p = procsig.acquire(4242, birth=1000)
        self.assertEqual(len(self.k.fds), 1)
        p.close()
        p.close()
        self.assertEqual(self.k.fds, {})
        self.assertEqual(len(self.k.signals("close")), 1)  # el mismo número de descriptor se podría reutilizar: una vez

    def test_the_context_manager_closes_it_even_if_the_body_fails(self):
        self.k.spawn(4242)
        with self.assertRaises(RuntimeError):
            with procsig.acquire(4242, birth=1000):
                raise RuntimeError("x")
        self.assertEqual(self.k.fds, {})

    def test_no_descriptor_leaks_when_the_identity_check_raises(self):
        self.k.spawn(4242)
        with mock.patch.object(procsig, "birth_of", side_effect=RuntimeError("x")):
            with self.assertRaises(RuntimeError):
                procsig.acquire(4242, birth=1000)
        self.assertEqual(self.k.fds, {})


class FallbackTests(KernelCase):
    """Sin pidfd: la señal sale por pid, con la identidad comprobada al abrir y otra vez justo antes de enviar."""

    def test_a_kernel_without_pidfd_is_said_and_remembered(self):
        self.k.open_error = errno.ENOSYS
        self.k.spawn(4242)
        p = procsig.acquire(4242, birth=1000)
        self.assertEqual(p.mode, "kill")
        self.assertIn("5.3", p.reason)
        self.assertEqual(procsig.status()["mode"], "kill")
        opens = len(self.k.signals("open"))
        procsig.acquire(4242, birth=1000).close()
        self.assertEqual(len(self.k.signals("open")), opens)  # no vuelve a llamar a lo que el kernel no tiene

    def test_the_fallback_sends_by_pid_after_checking_who_it_is(self):
        self.k.open_error = errno.ENOSYS
        self.k.spawn(4242)
        with procsig.acquire(4242, birth=1000) as p:
            self.assertTrue(p.send(signal.SIGSTOP))
        self.assertEqual(self.k.signals("kill"), [("kill", 4242, signal.SIGSTOP)])

    def test_the_fallback_checks_again_right_before_each_signal(self):
        self.k.open_error = errno.ENOSYS
        self.k.spawn(4242)
        p = procsig.acquire(4242, birth=1000)
        self.assertTrue(p.send(signal.SIGSTOP))
        self.k.die(4242, reuse_as={"birth": 2000, "exe": "/usr/sbin/sshd", "uid": 0})
        self.assertFalse(p.send(signal.SIGKILL))  # el número ya es de otro: no se manda
        self.assertEqual(len(self.k.signals("kill")), 1)

    def test_the_fallback_does_not_open_a_process_that_is_another_one(self):
        self.k.open_error = errno.ENOSYS
        self.k.spawn(4242, birth=2000)
        self.assertIsNone(procsig.acquire(4242, birth=1000))

    def test_a_failure_to_open_that_is_not_ENOSYS_falls_back_this_time_only(self):
        self.k.open_error = errno.EMFILE
        self.k.spawn(4242)
        p = procsig.acquire(4242, birth=1000)
        self.assertEqual(p.mode, "kill")
        self.assertIn("pidfd_open failed", p.reason)
        self.k.open_error = None
        q = procsig.acquire(4242, birth=1000)
        self.assertEqual(q.mode, "pidfd")
        p.close()
        q.close()

    def test_the_switch_forces_the_fallback_without_asking_the_kernel(self):
        self.k.spawn(4242)
        with mock.patch.dict(os.environ, {"ARX_PIDFD": "0"}):
            p = procsig.acquire(4242, birth=1000)
            self.assertEqual((p.mode, procsig.status()["reason"]), ("kill", "ARX_PIDFD=0"))
        self.assertEqual(self.k.signals("open"), [])

    def test_python_without_pidfd_support(self):
        self.k.spawn(4242)
        fake = os.pidfd_open
        del os.pidfd_open
        try:
            self.assertEqual(procsig.status(), {"mode": "kill", "reason": "this Python or OS has no pidfd"})
            self.assertEqual(procsig.acquire(4242, birth=1000).mode, "kill")
        finally:
            os.pidfd_open = fake

    def test_a_bare_pid_is_refused_even_without_pidfd(self):
        """Sin pidfd y sin nada que comprobar, la señal iría a quien tenga ese número: falla cerrado."""
        self.k.open_error = errno.ENOSYS
        self.k.spawn(4242)
        self.assertIsNone(procsig.acquire(4242))
        self.assertFalse(procsig.send(4242, signal.SIGCONT))
        self.assertEqual(self.k.signals("kill"), [])

    def test_a_bare_pid_is_refused_with_pidfd_too(self):
        self.k.spawn(4242)
        self.assertIsNone(procsig.acquire(4242))
        self.assertEqual(self.k.log, [])      # ni siquiera se abre

    def test_a_signal_to_a_process_that_died_is_false(self):
        self.k.open_error = errno.ENOSYS
        self.k.spawn(4242)
        p = procsig.acquire(4242, birth=1000)
        self.k.procs[4242]["alive"] = False
        self.assertFalse(p.send(signal.SIGKILL))


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                     "necesita pidfd de verdad (Linux 5.3+)")
class RealProcessTests(unittest.TestCase):
    """El kernel de verdad."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        os.environ.pop("ARX_PIDFD", None)
        procsig._unsupported["reason"] = None
        self.child = subprocess.Popen(["sleep", "60"])
        self.addCleanup(self.child.wait)
        self.addCleanup(self.child.kill)

    def state(self):
        with open(f"/proc/{self.child.pid}/stat", "rb") as f:
            return f.read().rpartition(b")")[2].split()[0].decode()

    def wait_state(self, want, secs=3.0):
        end = time.monotonic() + secs
        while time.monotonic() < end:
            if self.state() == want:
                return True
            time.sleep(0.01)
        return False

    def test_stop_continue_and_kill_a_real_process_by_pidfd(self):
        with procsig.acquire(self.child.pid, birth=procsig.birth_of(self.child.pid), exe=procsig.exe_of(self.child.pid)) as p:
            self.assertEqual(p.mode, "pidfd")
            self.assertTrue(p.send(signal.SIGSTOP))
            self.assertTrue(self.wait_state("T"))
            self.assertTrue(p.send(signal.SIGCONT))
            self.assertTrue(self.wait_state("S"))
            self.assertTrue(p.send(signal.SIGKILL))
        self.assertEqual(self.child.wait(timeout=5), -signal.SIGKILL)

    def test_a_dead_and_reaped_process_never_gets_the_signal(self):
        birth = procsig.birth_of(self.child.pid)
        p = procsig.acquire(self.child.pid, birth=birth)
        self.child.kill()
        self.child.wait()
        self.assertFalse(p.send(signal.SIGSTOP))
        p.close()
        self.assertIsNone(procsig.acquire(self.child.pid, birth=birth))

    def test_the_wrong_identity_is_not_opened(self):
        self.assertIsNone(procsig.acquire(self.child.pid, birth=1))
        self.assertIsNone(procsig.acquire(self.child.pid, exe="/no/es/este"))
        self.assertIsNone(procsig.acquire(self.child.pid, uid=os.getuid() + 1))

    def test_the_identity_readers_agree_with_the_kernel(self):
        # lo que dice el kernel (en EL mínimo, /usr/bin/sleep es un script de coreutils-single: el ejecutable es
        # /usr/bin/coreutils, no realpath de /bin/sleep)
        self.assertEqual(procsig.exe_of(self.child.pid), os.readlink(f"/proc/{self.child.pid}/exe"))
        self.assertEqual(procsig.uid_of(self.child.pid), os.getuid())
        self.assertIsInstance(procsig.birth_of(self.child.pid), int)
        self.assertIsNone(procsig.birth_of(2 ** 22 + 12345))


@unittest.skipUnless(sys.platform == "linux", "lee /proc")
class IdentityReadersTests(unittest.TestCase):
    def test_this_process(self):
        self.assertEqual(procsig.exe_of(os.getpid()), os.path.realpath(sys.executable) if not os.path.islink(sys.executable)
                         else procsig.exe_of(os.getpid()))
        self.assertEqual(procsig.uid_of(os.getpid()), os.getuid())
        self.assertIsInstance(procsig.birth_of(os.getpid()), int)


if __name__ == "__main__":
    unittest.main()

"""Remates de Q sobre la señal por pidfd (0.0.9.1).

(1) `proposals._reload_sshd` sin systemd mandaba un SIGHUP al pid de /run/sshd.pid sin pidfd ni identidad: un pid de un
archivo viejo que otro proceso ya lleva recibía el HUP (que mata por defecto). Ahora, por `procsig.send`, con el nacimiento y
el ejecutable del sshd que escucha (no el de una sesión, que se retitula `sshd: ana [priv]`).
(2) `procsig.acquire` sin ninguna identidad no verifica nada en el respaldo: falla cerrado.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"
from unittest import mock  # noqa: E402
# Que ninguna prueba de este módulo abra un pidfd de verdad sobre un pid inventado, solo mientras corren sus
# pruebas (setUpModule y tearDownModule): unittest importa todos los módulos antes de correr ninguno, y lo puesto
# aquí al importar se quedaba para las pruebas de los demás
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_PIDFD": "0"})

import signal
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import procsig  # noqa: E402


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    return d


class ReloadWithoutSystemd(unittest.TestCase):

    def setUp(self):
        d = _isolate(self)
        from arx.modules import proposals
        self.p = proposals
        self.pidfile = os.path.join(d, "sshd.pid")
        self.sent, self.opened, self.os_kill = [], [], []
        self.procs = {}         # pid → (exe, nacimiento, argv0)

        def send(pid, sig, birth=None, exe=None, uid=None):
            self.sent.append((pid, sig, {k: v for k, v in (("birth", birth), ("exe", exe)) if v is not None}))
            return True
        for obj, name, value in ((proposals, "SSHD_PIDFILE", self.pidfile), (runcmd, "tool", lambda c: None),
                                 (procsig, "send", send), (os, "kill", lambda pid, sig: self.os_kill.append((pid, sig))),
                                 (procsig, "exe_of", lambda pid: self.procs.get(pid, (None,))[0]),
                                 (procsig, "birth_of", lambda pid: self.procs[pid][1] if pid in self.procs else None),
                                 (proposals, "_argv0", lambda pid: self.procs[pid][2] if pid in self.procs else None)):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(lambda: self.assertEqual(self.os_kill, [], "señaló por os.kill"))

    def pid(self, text):
        with open(self.pidfile, "w") as f:
            f.write(text)

    def test_the_hup_goes_to_the_listening_sshd_by_birth_and_executable(self):
        self.procs[812] = ("/usr/sbin/sshd", 4242, "/usr/sbin/sshd")
        self.pid("812\n")
        self.assertTrue(self.p._reload_sshd())
        self.assertEqual(self.sent, [(812, signal.SIGHUP, {"birth": 4242, "exe": "/usr/sbin/sshd"})])

    def test_the_listener_renamed_by_recent_openssh_is_the_one_that_listens(self):
        """OpenSSH reciente retitula al maestro «sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups». Exigir
        «sshd» a secas dejaba sin aplicar toda propuesta de SSH sin systemd (mini-lab de la CI, v0.0.9.1)."""
        self.procs[812] = ("/usr/sbin/sshd", 4242, "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups")
        self.pid("812")
        self.assertTrue(self.p._reload_sshd())
        self.assertEqual(self.sent, [(812, signal.SIGHUP, {"birth": 4242, "exe": "/usr/sbin/sshd"})])

    def test_a_session_of_sshd_is_not_the_one_that_listens(self):
        """El pid del archivo ya es de una sesión (retitulada): un HUP ahí la mataría."""
        for title in ("sshd: ana [priv]", "sshd: ana@pts/0", "sshd-session: ana [priv]", "sshd: [accepted]"):
            self.procs[812] = ("/usr/sbin/sshd", 4242, title)
            self.pid("812")
            self.assertFalse(self.p._reload_sshd(), title)
        self.assertEqual(self.sent, [])

    def test_a_pid_that_is_another_program_gets_nothing(self):
        self.procs[812] = ("/usr/bin/nginx", 4242, "nginx: master process")
        self.pid("812")
        self.assertFalse(self.p._reload_sshd())
        self.assertEqual(self.sent, [])

    def test_the_title_is_not_the_proof_the_executable_is(self):
        """Un proceso cualquiera puede ponerse el título «sshd»; su ejecutable no lo elige."""
        self.procs[812] = ("/tmp/evil", 4242, "sshd")
        self.pid("812")
        self.assertFalse(self.p._reload_sshd())
        self.assertEqual(self.sent, [])

    def test_init_is_never_signalled_even_if_the_file_says_so(self):
        self.procs[1] = ("/usr/sbin/sshd", 1, "/usr/sbin/sshd")
        self.pid("1")
        self.assertFalse(self.p._reload_sshd())
        self.assertEqual(self.sent, [])

    def test_a_process_that_vanished_between_the_two_reads_gets_nothing(self):
        self.procs[812] = ("/usr/sbin/sshd", 4242, "/usr/sbin/sshd")
        self.pid("812")
        with mock.patch.object(procsig, "birth_of", lambda pid: None):
            self.assertFalse(self.p._reload_sshd())
        self.assertEqual(self.sent, [])

    def test_a_pid_that_no_longer_exists_gets_nothing(self):
        self.pid("812")
        self.assertFalse(self.p._reload_sshd())
        self.assertEqual(self.sent, [])

    def test_a_damaged_or_missing_pid_file_gets_nothing(self):
        self.assertFalse(self.p._reload_sshd())            # no existe
        for text in ("", "abc", "-5", "0", "1", "1 2", "812x"):
            self.pid(text)
            self.assertFalse(self.p._reload_sshd(), repr(text))
        self.assertEqual(self.sent, [])

    def test_a_signal_that_the_process_refuses_is_false(self):
        self.procs[812] = ("/usr/sbin/sshd", 4242, "/usr/sbin/sshd")
        self.pid("812")
        with mock.patch.object(procsig, "send", lambda *a, **k: False):
            self.assertFalse(self.p._reload_sshd())

    def test_with_systemd_nothing_is_signalled_by_pid(self):
        calls = []

        class R:
            returncode = 0
        with mock.patch.object(runcmd, "tool", lambda c: "/usr/bin/systemctl"), \
                mock.patch.object(self.p.subprocess, "run", lambda argv, **k: calls.append(argv) or R()):
            self.assertTrue(self.p._reload_sshd())
        self.assertEqual(calls[0][:2], ["systemctl", "reload"])
        self.assertEqual(self.sent, [])


class AnIdentityIsRequired(unittest.TestCase):

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        os.environ["ARX_PIDFD"] = "0"
        self.sent = []
        patch = mock.patch.object(os, "kill", lambda pid, sig: self.sent.append((pid, sig)))
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_bare_pid_is_never_signalled(self):
        self.assertIsNone(procsig.acquire(os.getpid()))
        self.assertFalse(procsig.send(os.getpid(), signal.SIGHUP))
        self.assertEqual(self.sent, [])

    def test_any_identity_is_enough_to_open(self):
        with mock.patch.object(procsig, "matches", lambda pid, **k: True):
            for kw in ({"birth": 1}, {"exe": "/x"}, {"uid": 0}):
                p = procsig.acquire(4242, **kw)
                self.assertIsNotNone(p, kw)
                p.close()

    def test_an_identity_of_zero_is_still_an_identity(self):
        with mock.patch.object(procsig, "matches", lambda pid, **k: True):
            self.assertIsNotNone(procsig.acquire(4242, uid=0))
            self.assertIsNotNone(procsig.acquire(4242, birth=0))


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


if __name__ == "__main__":
    unittest.main()

"""Un lector de fanotify parado nunca lee el grupo que hereda su número de descriptor (lab systemd de la CI, 0.0.9.1).

Sin conector netlink, `execwatch` para `execfanwatch` y `filewatch` arranca justo después: su grupo recibía el mismo
número de fd. El lector viejo seguía en `poll` sobre ese número; al despertar leía el permiso de `/etc/sudoers` del
grupo nuevo, no lo reconocía y cerraba su fd sin contestar. Quien abrió el fichero (el propio barrido, sshd con sus
claves, sudo) se quedaba esperando 35-77 s, y cada respuesta posterior con ese número liberaba a uno y colgaba al
siguiente.

Aquí el «grupo» es una tubería de verdad: los números de fd se reparten igual (el más bajo libre), así que sin el
arreglo la tubería nueva recibe el número del lector parado y este se lleva lo que hay en ella.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import select
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import execfanwatch, fanfd, filewatch  # noqa: E402

EVENT = b"\x18\x00\x00\x00\x03\x00\x18\x00" + b"\x00" * 16  # 24 bytes: lo que el grupo nuevo tiene en cola


def _quietly_close(*fds):
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


class _Reuse:
    """Lo común a los dos lectores; cada subclase dice su módulo y cómo marca."""
    module = None

    def mark_patch(self):
        raise NotImplementedError

    def setUp(self):
        self.old = dict(self.module._state)
        self.addCleanup(self.module._state.update, self.old)
        self.addCleanup(self.module._state.clear)

    def test_a_stopped_reader_never_reads_the_group_that_inherits_its_number(self):
        r, w = os.pipe()  # el grupo de este lector
        self.module._state.update(running=True, fd=r, mode="full", marks=[], failed=[])
        seen = {}

        class Poll:
            """Mientras el lector espera en poll: otro hilo lo para y otro módulo crea su grupo (con un evento)."""
            calls = 0

            def register(self, fd, mask):
                pass

            def poll(self, timeout):
                Poll.calls += 1
                if Poll.calls > 1:
                    return []
                test.module.stop()
                try:
                    os.write(w, b"x")
                    seen["released"] = False
                except BrokenPipeError:
                    seen["released"] = True  # nadie lee ya la tubería: el kernel soltó el grupo viejo
                nr, nw = os.pipe()
                os.write(nw, EVENT)
                seen["new"] = (nr, nw)
                return [(r, select.POLLIN)]

        test = self
        ready = self.module.threading.Event()
        with self.mark_patch(), mock.patch.object(self.module.select, "poll", Poll):
            self.module._listen(None, r, "", ready)
        nr, nw = seen["new"]
        self.addCleanup(_quietly_close, w, nr, nw)
        self.assertTrue(seen["released"], "parar debe soltar el grupo al momento (y lo pendiente con él)")
        self.assertNotEqual(nr, r, "el número del lector parado no puede reutilizarse mientras el lector viva")
        os.set_blocking(nr, False)
        self.assertEqual(os.read(nr, 100), EVENT, "el lector parado se llevó el evento del grupo nuevo")
        with self.assertRaises(OSError):
            os.fstat(r)  # al salir, el lector liberó su número (sin fugas)


class ExecFanReuseTests(_Reuse, unittest.TestCase):
    module = execfanwatch

    def mark_patch(self):
        def mark(libc, fd):
            execfanwatch._state.update(marks=["/"], failed=[])
            return ["/"], []
        return mock.patch.object(execfanwatch, "_mark_mounts", side_effect=mark)


class FileWatchReuseTests(_Reuse, unittest.TestCase):
    module = filewatch

    def mark_patch(self):
        return mock.patch.object(filewatch, "_mark",
                                 side_effect=lambda libc, fd: filewatch._state.update(marks=["/etc/shadow"], failed=[]))


class RetireTests(unittest.TestCase):

    def test_retire_releases_the_object_but_keeps_the_number(self):
        r, w = os.pipe()
        self.addCleanup(_quietly_close, r, w)
        fanfd.retire(r)
        with self.assertRaises(BrokenPipeError):
            os.write(w, b"x")  # el objeto ya no tiene quien lo lea: el kernel lo soltó
        self.assertEqual(os.read(r, 10), b"")  # y el número es /dev/null: un rezagado solo lee fin de fichero
        nr, nw = os.pipe()
        self.addCleanup(_quietly_close, nr, nw)
        self.assertNotIn(r, (nr, nw))
        self.assertFalse(os.get_inheritable(r))  # tampoco se hereda en un exec

    def test_release_frees_the_number(self):
        r, w = os.pipe()
        self.addCleanup(_quietly_close, w)
        fanfd.retire(r)
        fanfd.release(r)
        with self.assertRaises(OSError):
            os.fstat(r)
        fanfd.release(r)  # dos veces no rompe nada

    def test_without_dev_null_it_still_releases_the_object(self):
        r, w = os.pipe()
        self.addCleanup(_quietly_close, r, w)
        real_open = os.open
        with mock.patch.object(fanfd.os, "open",
                               side_effect=lambda p, *a, **k: (_ for _ in ()).throw(OSError("no /dev/null"))
                               if p == os.devnull else real_open(p, *a, **k)):
            fanfd.retire(r)
        with self.assertRaises(BrokenPipeError):
            os.write(w, b"x")


if __name__ == "__main__":
    unittest.main()

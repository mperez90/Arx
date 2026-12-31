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
import types  # noqa: E402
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


class ReadTests(unittest.TestCase):
    """Cada aviso leído abre un descriptor: se leen los que caben con una reserva, y el resto espera en la cola."""

    def setUp(self):
        self.limit, self.used, self.asked = 65536, 100, 0
        fanfd._free.update(at=float("-inf"), n=0)
        self.addCleanup(fanfd._free.update, at=float("-inf"), n=0)

        def used():
            self.asked += 1
            return self.used
        import resource
        for p in (mock.patch.object(resource, "getrlimit", lambda what: (self.limit, self.limit)), mock.patch.object(fanfd, "_open_now", used)):
            p.start()
            self.addCleanup(p.stop)

    def test_never_more_than_what_is_left_minus_the_reserve(self):
        for limit, used, events in ((65536, 100, 2730), (1024, 100, 1024 - 100 - 128), (1024, 800, 96), (1024, 895, 1), (1024, 896, 1),
                                    (1024, 1024, 1), (1024, 2000, 1), (4096, 100, 2730), (3000, 100, 2730), (2900, 100, 2672)):
            self.limit, self.used = limit, used
            fanfd._free.update(at=float("-inf"), n=0)
            self.assertEqual(fanfd.room(10.0), events * fanfd.EVENT_BYTES, (limit, used))

    def test_with_plenty_left_they_are_not_counted_at_every_read(self):
        for t in (10.0, 10.1, 10.2):
            fanfd.room(t)
        self.assertEqual(self.asked, 1)
        fanfd.room(10.3)
        self.assertEqual(self.asked, 2)
        self.limit = 3000          # pocos: se cuentan siempre
        fanfd.room(11.0)
        self.used = 2800
        self.assertEqual((fanfd.room(11.01), self.asked), (72 * fanfd.EVENT_BYTES, 4))

    def test_without_a_limit_or_without_proc(self):
        import resource
        self.limit = resource.RLIM_INFINITY
        self.assertEqual(fanfd.room(10.0), 2730 * fanfd.EVENT_BYTES)
        self.limit = 1024
        fanfd._free.update(at=float("-inf"), n=0)
        with mock.patch.object(fanfd, "_open_now", side_effect=OSError):
            self.assertEqual(fanfd.room(10.0), (512 - 128) * fanfd.EVENT_BYTES)

    def test_the_queue_is_read_to_the_end_little_by_little(self):
        self.limit, self.used = 1024, 1024 - 128 - 3      # tres por lectura
        r, w = os.pipe()
        self.addCleanup(_quietly_close, r, w)
        os.write(w, b"x" * fanfd.EVENT_BYTES * 7)
        sizes = []
        while True:
            data, emptied = fanfd.read(r)
            sizes.append(len(data) // fanfd.EVENT_BYTES)
            if emptied:
                break
        self.assertEqual(sizes, [3, 3, 1])

    def test_the_queue_is_empty_only_if_another_event_would_have_fit(self):
        for left, emptied in ((0, False), (100, False), (fanfd.SLACK - 1, False), (fanfd.SLACK, True), (fanfd.READ_MAX, True)):
            with mock.patch.object(fanfd, "room", lambda *_a: fanfd.READ_MAX), \
                    mock.patch.object(os, "read", lambda fd, size, left=left: b"x" * (size - left)):
                self.assertEqual(fanfd.read(7)[1], emptied, left)

    def test_an_event_the_kernel_did_not_give_says_nothing_of_the_queue(self):
        with mock.patch.object(os, "read", side_effect=PermissionError(1, "x")):
            self.assertEqual(fanfd.read(7), (b"", False))
        with mock.patch.object(os, "read", side_effect=BlockingIOError(11, "x")), self.assertRaises(BlockingIOError):
            fanfd.read(7)

    def test_whoever_drains_the_queue_goes_on_past_it(self):
        from arx.modules import gate
        r, w = os.pipe()
        self.addCleanup(_quietly_close, r, w)
        got = [(b"", False), (b"x", False), (b"", True), (b"x", True)]
        with mock.patch.object(fanfd, "read", lambda fd: got.pop(0)), mock.patch.object(gate, "parse", lambda data: []):
            gate.allow_pending(r)
        self.assertEqual(len(got), 1)

    def test_each_other_reader_goes_on_past_it_too(self):
        from arx.modules import authorwatch, gateown, weblog
        r, w = os.pipe()                                   # con algo dentro: `select` dice que hay
        self.addCleanup(_quietly_close, r, w)
        os.write(w, b"x")
        own = gateown.Own(types.SimpleNamespace(fd=r), None, 0)
        readers = (("author", lambda: authorwatch._read(9)), ("web", weblog.drain), ("own", own.read))
        for mod in (authorwatch, weblog):
            p = mock.patch.dict(mod._state, fd=r)
            p.start()
            self.addCleanup(p.stop)
        for name, call in readers:
            got = [(b"", False), (b"", False), (b"ab", True), (b"", True)]
            with self.subTest(name), mock.patch.object(fanfd, "read", lambda *_a, got=got, **_kw: got.pop(0)), \
                    mock.patch.object(authorwatch, "parse", lambda data: []), mock.patch.object(weblog, "refresh_trusted"):
                call()
                self.assertEqual(len(got), 1 if name == "own" else 0)

    def test_the_author_reader_stops_at_its_limit_also_with_what_was_not_given(self):
        from arx.modules import authorwatch
        read = mock.Mock(return_value=(b"", False))
        with mock.patch.object(fanfd, "read", read):
            self.assertEqual(authorwatch._read(5), 5)
        self.assertEqual(read.call_count, 5)

    def test_each_reader_says_what_an_event_brings(self):
        self.limit, self.used = 1024, 1024 - 128 - 9
        self.assertEqual(fanfd.room(10.0, **fanfd.PIDFD_EVENT), 4 * 32)
        self.limit = 65536
        fanfd._free.update(at=float("-inf"), n=0)
        self.assertEqual(fanfd.room(10.0, **fanfd.PIDFD_EVENT), fanfd.READ_MAX)
        self.assertEqual(fanfd.room(10.0, events=fanfd.NOTICES), fanfd.NOTICES * fanfd.EVENT_BYTES)

    def test_readers_at_once_share_what_is_left(self):
        self.limit, self.used = 1024, 1024 - 128 - 300
        asked = []

        def read(fd, size):
            asked.append(size // fanfd.EVENT_BYTES)
            if fd < 9:             # mientras uno lee, lee otro
                fanfd.read(fd + 1, events=200)
            return b"x" * fanfd.EVENT_BYTES
        with mock.patch.object(os, "read", read):
            fanfd.read(7, events=200)
        self.assertEqual(asked, [200, 100, 1])
        self.assertEqual(fanfd._free["taking"], 0)

    def test_what_was_read_counts_before_the_next_count(self):
        self.limit, self.used = 8192, 100
        with mock.patch.object(os, "read", lambda fd, size: b"x" * size), mock.patch.object(fanfd.time, "monotonic", lambda: 10.0):
            fanfd.read(7)
            self.assertEqual((fanfd._free["n"], self.asked), (8192 - 100 - 128 - 2730, 1))
            self.used += 2730
            fanfd.read(8)
            self.assertEqual(self.asked, 2)        # ya no sobran: se cuentan otra vez

    def test_a_read_that_fails_gives_its_share_back(self):
        with mock.patch.object(os, "read", side_effect=BlockingIOError), self.assertRaises(BlockingIOError):
            fanfd.read(7)
        self.assertEqual(fanfd._free["taking"], 0)

    def test_a_reader_of_names_always_asks_for_room_for_one(self):
        fanfd._free.update(at=float("-inf"), n=0)
        with mock.patch.object(os, "read", return_value=b"") as read, \
                mock.patch.object(fanfd, "_open_now", return_value=8000), \
                mock.patch("resource.getrlimit", return_value=(8192, 8192)):
            fanfd.read(7, size=64, events=256, least=512)
            read.assert_called_with(7, 64 * (8192 - 8000 - fanfd.RESERVE) if 8192 - 8000 - fanfd.RESERVE > 8 else 512)
            fanfd._free.update(at=float("-inf"), n=0)
            fanfd._open_now.return_value = 8192
            fanfd.read(7, size=64, events=256, least=512)
            read.assert_called_with(7, 512)

    def test_every_reader_that_gets_descriptors_uses_it(self):
        import ast
        import inspect

        from arx.modules import authorwatch, depinstall, gate, gateown, kdumpid, kubenode, ransomware, weblog, webrce
        for mod, where in ((gate, 2), (gateown, 2), (execfanwatch, 1), (filewatch, 1), (kdumpid, 1), (ransomware, 1),
                           (weblog, 1), (webrce, 1), (depinstall, 1), (kubenode, 1), (authorwatch, 1)):
            calls = [ast.unparse(n.func) for n in ast.walk(ast.parse(inspect.getsource(mod))) if isinstance(n, ast.Call)]
            self.assertEqual(calls.count("fanfd.read"), where, mod.__name__)


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · V1: quién está de verdad al otro lado de una conexión del gate (arx.modules.peerid).

La identidad es el pidfd de la conexión (el de connect; donde el núcleo no lo da, uno abierto al aceptar), nunca el número
de pid. Que ese proceso tenga AHORA el otro extremo se comprueba sobre el descriptor que se le coge (pidfd_getfd): su
cookie y sock_diag exacto en los dos sentidos; el número de inodo de /proc solo elige candidatos. Close-on-exec cuando se
pide. Sin con qué comprobarlo, no (Unverifiable), y nunca se vuelve al número.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import socket  # noqa: E402
import stat  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import fusefence, peerid  # noqa: E402


def is_socket(fd):
    """La de peerid lee el nombre que da el núcleo de Linux."""
    return stat.S_ISSOCK(os.fstat(fd).st_mode)


class _Conn:
    def __init__(self, peerpidfd=None, err=None):
        self.peerpidfd, self.err = peerpidfd, err

    def getsockopt(self, level, opt, *a):
        if self.err is not None:
            raise OSError(self.err, os.strerror(self.err))
        return self.peerpidfd

    def fileno(self):
        return 3


class TheIdentityIsThePidfdOfTheConnection(unittest.TestCase):
    def test_the_one_of_connect_when_the_kernel_gives_it(self):
        self.assertEqual(peerid.peer_pidfd(_Conn(peerpidfd=9), 1234), (9, None))

    def setUp(self):
        p = mock.patch.dict(peerid._kernel, {"peerpidfd": False}, clear=True)
        p.start()
        self.addCleanup(p.stop)

    def test_without_it_in_the_kernel_one_opened_when_accepting(self):
        from arx.modules import opwrites
        with mock.patch.object(opwrites, "_pidfd", lambda pid: 11):
            for err in (errno.ENOPROTOOPT, errno.EOPNOTSUPP, 92):
                self.assertEqual(peerid.peer_pidfd(_Conn(err=err), 1234), (11, None), err)
        for bad in (None, -1):
            with mock.patch.object(opwrites, "_pidfd", lambda pid, b=bad: b):
                self.assertEqual(peerid.peer_pidfd(_Conn(err=errno.ENOPROTOOPT), 1234), (None, "pidfd_open"))

    def test_if_the_kernel_gives_it_and_it_fails_there_is_none(self):
        """El que conectó ya no existe (6.8 y 6.12 dan EINVAL; 6.17, ESRCH): el número es ya de otro; no se abre por
        número. Tampoco con una opción que el núcleo sí tiene (lo dice un par propio)."""
        from arx.modules import opwrites
        opened = []
        with mock.patch.object(opwrites, "_pidfd", lambda pid: opened.append(pid) or 11):
            for err in (errno.ESRCH, errno.EINVAL):
                fd, why = peerid.peer_pidfd(_Conn(err=err), 1234)
                self.assertEqual(fd, None, err)
                self.assertIn(errno.errorcode[err], why)
            peerid._kernel["peerpidfd"] = True
            fd, why = peerid.peer_pidfd(_Conn(err=errno.ENOPROTOOPT), 1234)
            self.assertIsNone(fd, "con la opción en el núcleo, ninguna caída al número")
        self.assertEqual(opened, [])

    def test_whether_the_kernel_has_it_is_asked_once_on_a_pair_of_its_own(self):
        peerid._kernel.clear()
        made = []

        class Pair:
            def __init__(self, err):
                self.err = err

            def getsockopt(self, *a):
                made.append(1)
                if self.err:
                    raise OSError(self.err, "x")
                return -1

            def close(self):
                pass
        for err, want in ((errno.ENOPROTOOPT, False), (errno.EINVAL, True), (None, True)):
            peerid._kernel.clear()
            with mock.patch.object(peerid.socket, "socketpair", lambda *a, e=err: (Pair(e), Pair(e))):
                self.assertIs(peerid.peerpidfd_supported(), want, err)
                self.assertIs(peerid.peerpidfd_supported(), want)
        self.assertEqual(len(made), 3, "una vez cada uno")

    def test_no_pid_no_pidfd(self):
        self.assertEqual(peerid.peer_pidfd(_Conn(err=errno.ENOPROTOOPT), None), (None, "pid"))
        self.assertEqual(peerid.peer_pidfd(_Conn(err=errno.ENOPROTOOPT), 0), (None, "pid"))


def _diag_reply(ino, ck, peer=None, err=None):
    if err is not None:
        body = struct.pack("=i", -err) + bytes(16)
        return struct.pack("=IHHII", 16 + len(body), peerid.NLMSG_ERROR, 0, 1, 0) + body
    msg = struct.pack("=BBBBI", socket.AF_UNIX, socket.SOCK_STREAM, 1, 0, ino) + struct.pack("=Q", ck)
    if peer is not None:
        msg += struct.pack("=HHI", 8, peerid.UNIX_DIAG_PEER, peer)
    return struct.pack("=IHHII", 16 + len(msg), peerid.SOCK_DIAG_BY_FAMILY, 0, 1, 0) + msg


class _NL:
    def __init__(self, reply=None, fail=None):
        self.reply, self.fail, self.sent = reply, fail, []

    def __call__(self, *a, **kw):
        if self.fail is not None:
            raise self.fail
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def send(self, data):
        self.sent.append(data)

    def recv(self, n):
        return self.reply


class SockDiagIsExact(unittest.TestCase):
    def diag(self, reply=None, fail=None, ino=100, ck=7, answers=True):
        nl = _NL(reply, fail)
        with mock.patch.object(peerid.socket, "socket", nl), \
                mock.patch.object(peerid, "_diag_answers", lambda timeout=0: answers), \
                mock.patch.object(peerid.socket, "AF_NETLINK", 16, create=True):
            return peerid.diag_peer(ino, ck), nl

    def test_the_peer_of_that_socket_with_that_cookie(self):
        got, nl = self.diag(_diag_reply(100, 7, peer=200))
        self.assertEqual(got, 200)
        req = nl.sent[0][16:]
        self.assertEqual(struct.unpack_from("=I", req, 8)[0], 100, "el inodo pedido")
        self.assertEqual(struct.unpack_from("=Q", req, 16)[0], 7, "con su cookie")

    def test_another_socket_with_the_same_number_does_not_match(self):
        self.assertIsNone(self.diag(_diag_reply(100, 8, peer=200))[0])
        self.assertIsNone(self.diag(_diag_reply(101, 7, peer=200))[0])

    def test_not_there_or_another_cookie_is_none(self):
        self.assertIsNone(self.diag(_diag_reply(0, 0, err=errno.ENOENT))[0])
        self.assertIsNone(self.diag(_diag_reply(0, 0, err=errno.ESTALE))[0])

    def test_enoent_also_for_a_socket_of_its_own_is_no_unix_diag(self):
        """Sin el módulo, __sock_diag_cmd da ENOENT (no EPROTONOSUPPORT): no es «no hay par»."""
        with self.assertRaises(peerid.Unverifiable) as got:
            self.diag(_diag_reply(0, 0, err=errno.ENOENT), answers=False)
        self.assertEqual(str(got.exception), "unix_diag")
        self.assertIsNone(self.diag(_diag_reply(0, 0, err=errno.ESTALE), answers=False)[0], "otra cookie: hay módulo")

    def test_without_unix_diag_it_cannot_be_checked(self):
        with self.assertRaises(peerid.Unverifiable):
            self.diag(fail=OSError(errno.EPROTONOSUPPORT, "x"))
        with self.assertRaises(peerid.Unverifiable):
            self.diag(_diag_reply(0, 0, err=errno.EINVAL))
        with self.assertRaises(peerid.Unverifiable):
            self.diag(b"\0" * 8)

    def test_a_number_out_of_range_is_not_asked(self):
        self.assertIsNone(peerid.diag_peer(0, 7))
        self.assertIsNone(peerid.diag_peer(1 << 33, 7))


class _Proc:
    """El proceso de un pidfd y su tabla de descriptores, en un núcleo de mentira: cada descriptor, (inodo, cookie,
    close-on-exec); sock_diag sabe de qué par es cada (inodo, cookie)."""
    MINE, MY_CK = 100, 7

    def __init__(self, table, peers, pid=500, alive=True, getfd_err=None, listed=True):
        self.table, self.peers, self.pid, self.live = table, peers, pid, alive
        self.getfd_err, self.listed, self.got, self.closed = getfd_err, listed, {}, []
        self.next = 1000

    def patches(self):
        st_conn = mock.Mock(st_ino=self.MINE, st_mode=stat.S_IFSOCK)

        def fstat(fd):
            if fd == 3:
                return st_conn
            n = self.got[fd]
            return mock.Mock(st_ino=self.table[n][0], st_mode=stat.S_IFSOCK)

        def cookie(fd):
            return self.MY_CK if fd == 3 else self.table[self.got[fd]][1]

        def getfd(pidfd, n):
            if self.getfd_err is not None:
                raise OSError(self.getfd_err, "x")
            if n not in self.table:
                raise OSError(errno.EBADF, "EBADF")
            self.next += 1
            self.got[self.next] = n
            return self.next

        def candidates(pid, want):
            if not self.listed:
                return None
            return [n for n, (ino, _ck, _ce) in self.table.items() if ino == want]
        return [mock.patch.object(peerid, "_is_socket", lambda fd: True),
                mock.patch.object(peerid, "pidfd_pid", lambda fd: self.pid),
                mock.patch.object(peerid, "alive", lambda fd: self.live),
                mock.patch.object(peerid.os, "fstat", fstat),
                mock.patch.object(peerid.os, "close", self.closed.append),
                mock.patch.object(peerid, "cookie", cookie),
                mock.patch.object(peerid, "diag_peer", lambda ino, ck: self.peers.get((ino, ck))),
                mock.patch.object(peerid, "_getfd", getfd),
                mock.patch.object(peerid, "_candidates", candidates),
                mock.patch.object(peerid, "_cloexec", lambda pid, n: self.table[n][2]),
                mock.patch.object(peerid, "MAX_SCAN_FDS", 64)]

    def holds(self, cloexec=False):
        ps = self.patches()
        for p in ps:
            p.start()
        try:
            return peerid.holds(_Conn(), 9, cloexec=cloexec)
        finally:
            for p in reversed(ps):
                p.stop()


class ItIsNoLongerASocket(unittest.TestCase):
    """El proceso cambia lo que tiene en un número cuando quiere: entre elegirlo y cogerlo puede haber ya otra cosa."""
    TABLE = {5: (200, 8, True), 6: (200, 8, True)}
    PEERS = {(100, 7): 200, (200, 8): 100}

    def setUp(self):
        self.p, self.others, self.risky, self.asked, self.born = _Proc(self.TABLE, self.PEERS), {5}, set(), [], "1"
        self.closers = {}

        def fstat(fd, real=self.p.patches()[3].new):
            self.asked.append(self.p.got.get(fd))
            return real(fd)

        def close(fd):
            self.closers[self.p.got[fd]] = threading.current_thread()
            self.p.closed.append(fd)
        for p in (*self.p.patches(), mock.patch.dict(peerid._apart, clear=True),
                  mock.patch.object(peerid.os, "fstat", fstat), mock.patch.object(peerid.os, "close", close),
                  mock.patch.object(peerid, "_is_socket", lambda fd: self.p.got[fd] not in self.others),
                  mock.patch.object(peerid, "_born", lambda pid: self.born),
                  mock.patch.object(fusefence, "fd_risky", lambda fd, pid=None: pid == 500 and self.p.got[fd] in self.risky)):
            p.start()
            self.addCleanup(p.stop)

    def holds(self):
        self.p.got.clear()
        self.p.closed.clear()
        self.asked.clear()
        return peerid.holds(_Conn(), 9), sorted(self.p.got.values()), sorted(self.p.got[fd] for fd in self.p.closed)

    def test_another_file_is_closed_apart_and_the_search_goes_on(self):
        self.assertEqual(self.holds(), (None, [5, 6], [5, 6]))
        self.assertNotIn(5, self.asked)
        self.assertIsNot(self.closers[5], threading.main_thread())
        self.assertIs(self.closers[6], threading.main_thread(), "el que se buscaba")
        self.assertEqual(peerid._apart, {})

    def test_one_that_an_account_serves_is_neither_looked_at_nor_closed(self):
        self.risky = {5}
        self.assertEqual(self.holds(), ("does not hold it", [5], []))
        self.assertNotIn(5, self.asked)
        for _ in range(2):                                      # y a ese proceso no se le coge nada más
            why, got, _closed = self.holds()
            self.assertTrue(why.startswith("unverifiable: "), why)
            self.assertEqual(got, [])
        self.others, self.risky, self.born = set(), set(), "2"  # otro proceso con ese número
        self.assertEqual(self.holds(), (None, [5], [5]))

    def test_a_socket_that_is_not_the_one_is_closed_apart(self):
        self.others = set()
        self.p.table = {5: (200, 99, True), 6: (200, 8, True)}
        self.assertEqual(self.holds(), (None, [5, 6], [5, 6]))
        self.assertIsNot(self.closers[5], threading.main_thread())

    def test_while_one_is_still_closing_nothing_else_is_taken_from_it(self):
        go, close = threading.Event(), peerid.os.close
        self.addCleanup(go.set)

        def slow(fd):
            if self.p.got[fd] == 5:
                go.wait(60)
            close(fd)
        with mock.patch.object(peerid.os, "close", slow), mock.patch.object(peerid, "SHUT_S", 0.05):
            began = time.monotonic()
            self.assertEqual(self.holds(), ("does not hold it", [5], []))
            self.assertLess(time.monotonic() - began, 30)
            (closing,) = peerid._apart.values()
            self.assertTrue(peerid.holds(_Conn(), 9).startswith("unverifiable: "))
            go.set()
            closing.join(60)
            self.others = set()
            self.assertEqual(self.holds(), (None, [5], [5]), "acabó: se le vuelve a mirar")
        self.assertEqual(peerid._apart, {})

    def test_without_room_for_a_thread_it_stays_open(self):
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            self.assertEqual(self.holds(), ("does not hold it", [5], []))
        self.assertEqual(list(peerid._apart), [(500, "1")])

    def test_there_is_a_limit(self):
        self.others = set()
        for n in range(peerid.APART_MAX):
            self.assertEqual(self.holds()[0], None, n)
            peerid._apart[(1000 + n, "1")] = 50 + n
        why, got, _closed = self.holds()
        self.assertTrue(why.startswith("unverifiable: "), why)
        self.assertEqual(got, [])


class LettingGo(unittest.TestCase):
    """Con descriptores de verdad."""

    def setUp(self):
        ps = [mock.patch.dict(peerid._apart, clear=True)]
        if not sys.platform.startswith("linux"):
            ps.append(mock.patch.object(peerid, "_is_socket", is_socket))
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    def test_a_socket_that_waits_to_send_what_it_has_left(self):
        srv = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(srv.close)
        a = socket.create_connection(srv.getsockname())
        b, _ = srv.accept()
        self.addCleanup(b.close)
        a.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 60))
        a.setblocking(False)
        with contextlib.suppress(BlockingIOError):
            while True:
                a.send(b"x" * 65536)
        a.setblocking(True)
        with mock.patch.object(peerid, "SHUT_S", 0.2):
            began = time.monotonic()
            peerid._let_go(a.detach(), (500, "1"))
            self.assertLess(time.monotonic() - began, 30)
        closing = peerid._apart[(500, "1")]
        self.assertTrue(closing.is_alive())
        self.assertIsNotNone(peerid._set_apart((500, "1")))
        self.assertIsNone(peerid._set_apart((500, "2")))
        b.settimeout(60)
        while b.recv(1 << 20):
            pass
        closing.join(60)
        self.assertIsNone(peerid._set_apart((500, "1")))

    def test_what_closes_at_once_leaves_nothing(self):
        a, b = socket.socketpair()
        self.addCleanup(b.close)
        for fd in (a.detach(), os.open(os.devnull, os.O_RDONLY)):
            peerid._let_go(fd, (500, "1"))
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(peerid._apart, {})

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "pidfd_open"), "Linux: pidfd")
    def test_from_a_process(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        pidfd = os.pidfd_open(os.getpid())
        self.addCleanup(os.close, pidfd)
        who = (os.getpid(), peerid._born(os.getpid()))
        self.assertTrue(who[1].isdigit())
        try:
            d = peerid._take(pidfd, who, a.fileno())
        except PermissionError:
            self.skipTest("pidfd_getfd")
        self.assertEqual(os.fstat(d).st_ino, os.fstat(a.fileno()).st_ino)
        os.close(d)
        with tempfile.TemporaryFile() as f:
            r, w = os.pipe()
            self.addCleanup(os.close, r)
            self.addCleanup(os.close, w)
            before = len(os.listdir("/proc/self/fd"))
            for fd in (f.fileno(), r, w, pidfd):
                self.assertIsNone(peerid._take(pidfd, who, fd))
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        self.assertEqual(peerid._apart, {})


class TheProcessHoldsTheOtherEndNow(unittest.TestCase):
    MINE, MY_CK, THEIRS, THEIR_CK = 100, 7, 200, 8

    def peers(self):
        return {(self.MINE, self.MY_CK): self.THEIRS, (self.THEIRS, self.THEIR_CK): self.MINE}

    def test_it_holds_it(self):
        p = _Proc({5: (self.THEIRS, self.THEIR_CK, True)}, self.peers())
        self.assertIsNone(p.holds())
        self.assertTrue(all(fd in p.closed for fd in p.got), "lo cogido se suelta")

    def test_the_same_number_but_another_socket_is_not_it(self):
        """El número de inodo de /proc no identifica un socket (32 bits, todas las familias): decide la cookie."""
        p = _Proc({5: (self.THEIRS, 99, True)}, self.peers())
        self.assertEqual(p.holds(), "does not hold it")

    def test_it_must_be_close_on_exec_when_asked(self):
        """Un descriptor heredado a través de un exec no lleva close-on-exec: para estos papeles, no vale."""
        p = _Proc({5: (self.THEIRS, self.THEIR_CK, False)}, self.peers())
        self.assertEqual(p.holds(cloexec=True), "not close-on-exec")
        self.assertIsNone(p.holds(cloexec=False))
        p = _Proc({5: (self.THEIRS, self.THEIR_CK, None)}, self.peers())
        self.assertEqual(p.holds(cloexec=True), "not close-on-exec", "sin poder leerlo, no")

    def test_without_proc_every_number_is_tried(self):
        p = _Proc({41: (self.THEIRS, self.THEIR_CK, True)}, self.peers(), listed=False)
        self.assertIsNone(p.holds())

    def test_gone_or_no_peer(self):
        self.assertEqual(_Proc({}, self.peers(), pid=None).holds(), "gone")
        self.assertEqual(_Proc({}, self.peers(), alive=False).holds(), "gone")
        self.assertEqual(_Proc({}, {}).holds(), "no peer")

    def test_without_permission_it_goes_the_read_only_way(self):
        """kernel.yama.ptrace_scope=3 niega pidfd_getfd también con CAP_SYS_PTRACE: lo de solo lectura."""
        for err in (errno.EPERM, errno.EACCES):
            asked = []
            with mock.patch.object(peerid, "holds_read_only",
                                   lambda pidfd, pid, mine, theirs, cands, cloexec=False:
                                   asked.append((pid, mine, theirs, cands, cloexec)) or None):
                self.assertIsNone(_Proc({5: (self.THEIRS, self.THEIR_CK, True)}, self.peers(),
                                        getfd_err=err).holds(cloexec=True), err)
            self.assertEqual(asked, [(500, self.MINE, self.THEIRS, [5], True)])

    def test_without_the_call_it_cannot_be_checked(self):
        with self.assertRaises(peerid.Unverifiable):
            _Proc({5: (self.THEIRS, self.THEIR_CK, True)}, self.peers(), getfd_err=errno.ENOSYS).holds()
        self.assertEqual(_Proc({5: (self.THEIRS, self.THEIR_CK, True)}, self.peers(),
                               getfd_err=errno.ESRCH).holds(), "gone")

    def test_one_that_went_while_looking_is_gone(self):
        p = _Proc({5: (self.THEIRS, self.THEIR_CK, True)}, self.peers())
        pids = iter([500, None])
        ps = p.patches()
        for x in ps:
            x.start()
        try:
            with mock.patch.object(peerid, "pidfd_pid", lambda fd: next(pids)):
                self.assertEqual(peerid.holds(_Conn(), 9), "gone")
        finally:
            for x in reversed(ps):
                x.stop()

    def test_without_its_own_cookie_it_cannot_be_checked(self):
        p = _Proc({}, self.peers())
        ps = p.patches()
        for x in ps:
            x.start()
        try:
            with mock.patch.object(peerid, "cookie", lambda fd: None), self.assertRaises(peerid.Unverifiable):
                peerid.holds(_Conn(), 9)
        finally:
            for x in reversed(ps):
                x.stop()


class WhatProcSays(unittest.TestCase):
    def test_the_candidates_are_only_a_hint(self):
        with mock.patch.object(peerid.os, "listdir", lambda p: ["3", "4", "x"]), \
                mock.patch.object(peerid.os, "readlink", lambda p: {"3": "socket:[200]", "4": "socket:[201]"}.get(
                    p.rsplit("/", 1)[1], "pipe:[1]")):
            self.assertEqual(peerid._candidates(500, 200), [3])
        with mock.patch.object(peerid.os, "listdir", mock.Mock(side_effect=PermissionError(13, "EACCES"))):
            self.assertIsNone(peerid._candidates(500, 200), "hidepid: se miran todos")

    def test_close_on_exec_from_fdinfo(self):
        def fdinfo(text):
            return mock.mock_open(read_data=text)
        with mock.patch("builtins.open", fdinfo("pos:\t0\nflags:\t02000002\nmnt_id:\t9\n")):
            self.assertTrue(peerid._cloexec(500, 3))
        with mock.patch("builtins.open", fdinfo("pos:\t0\nflags:\t00000002\n")):
            self.assertFalse(peerid._cloexec(500, 3))
        with mock.patch("builtins.open", mock.Mock(side_effect=OSError(2, "ENOENT"))):
            self.assertIsNone(peerid._cloexec(500, 3))

    def test_the_pid_of_a_pidfd(self):
        with mock.patch("builtins.open", mock.mock_open(read_data="pos:\t0\nPid:\t500\nNSpid:\t500\n")):
            self.assertEqual(peerid.pidfd_pid(9), 500)
        with mock.patch("builtins.open", mock.mock_open(read_data="Pid:\t-1\n")):
            self.assertIsNone(peerid.pidfd_pid(9), "ya salió")


class OnlyTheOtherEndIsAskedAbout(unittest.TestCase):
    """El coste por petición: a sock_diag solo se le pregunta por el descriptor que es el otro extremo, no por cada
    socket que el proceso tenga."""

    def test_a_descriptor_of_another_socket_is_not_asked_about(self):
        p = _Proc({5: (300, 9, True), 6: (200, 8, True)}, {(100, 7): 200, (200, 8): 100}, listed=False)
        asked = []
        ps = p.patches()
        for x in ps:
            x.start()
        try:
            real = peerid.diag_peer
            with mock.patch.object(peerid, "diag_peer", lambda ino, ck: asked.append(ino) or real(ino, ck)):
                self.assertIsNone(peerid.holds(_Conn(), 9))
        finally:
            for x in reversed(ps):
                x.stop()
        self.assertEqual(asked, [100, 200], "el suyo y el otro extremo; el de otro socket (300), no")


class TheGateChecksItInEachRequest(unittest.TestCase):
    """selfprotect: el papel de quien habla por una conexión del gate, solo si es de verdad el de esa conexión."""

    def setUp(self):
        from arx.modules import selfprotect
        self.sp = selfprotect
        self.addCleanup(lambda: setattr(selfprotect._PEER, "cur", None))

    def verified(self, pidfd=9, of=500, holds=None, raises=None):
        def h(conn, fd, cloexec=False):
            if raises is not None:
                raise raises
            return holds
        with mock.patch.object(peerid, "pidfd_pid", lambda fd: of), mock.patch.object(peerid, "holds", h):
            return self.sp._conn_verified(object(), pidfd, 500)

    def test_the_process_of_the_pidfd_holding_the_other_end(self):
        self.assertTrue(self.verified())

    def test_without_pidfd_another_process_or_not_holding_it_no(self):
        """No, y se cuenta aparte: un cliente que se cansó y cerró («gone», «no peer») no es algo que no se pudo
        comprobar (lo último que dice arx doctor es solo eso)."""
        with mock.patch.dict(self.sp._peer_why, {}, clear=True):
            self.assertFalse(self.verified(pidfd=None))
            self.assertFalse(self.verified(of=501))
            self.assertFalse(self.verified(holds="does not hold it"))
            self.assertFalse(self.verified(holds="gone"))
            self.assertNotIn("last", self.sp._peer_why)
            self.assertEqual(self.sp._peer_why["counts"], {"no pidfd": 1, "another process": 1, "does not hold it": 1,
                                                           "gone": 1})

    def test_without_how_to_check_it_no_and_it_is_said_once(self):
        import io
        import contextlib
        out = io.StringIO()
        with mock.patch.dict(self.sp._peer_why, {}, clear=True), contextlib.redirect_stdout(out):
            self.assertFalse(self.verified(raises=peerid.Unverifiable("sock_diag: x")))
            self.assertIn("unverifiable", self.sp._peer_why["last"])
            self.assertFalse(self.verified(raises=peerid.Unverifiable("sock_diag: x")))
            self.assertFalse(self.verified(raises=RuntimeError("x")))
        self.assertEqual(out.getvalue().count("reiniciar el servidor"), 1, "una vez, con la salida")

    def fallback(self, name=None, name_raises=None, unit_role=False, supported=True, alive=True):
        def h(conn, fd, cloexec=False):
            raise peerid.Unverifiable("unix_diag")

        def e(conn, fd, cloexec=False):
            if name_raises is not None:
                raise name_raises
            return name
        with mock.patch.object(peerid, "pidfd_pid", lambda fd: 500), mock.patch.object(peerid, "holds", h), \
                mock.patch.object(peerid, "holds_by_name", e), \
                mock.patch.object(peerid, "peerpidfd_supported", lambda: supported), \
                mock.patch.object(peerid, "alive", lambda fd: alive), \
                mock.patch("sys.stdout"):
            return self.sp._conn_verified(object(), 9, 500, unit_role=unit_role)

    def test_without_unix_diag_by_the_name(self):
        with mock.patch.dict(self.sp._peer_why, {}, clear=True):
            self.assertTrue(self.fallback(name=None))
            self.assertEqual(self.sp._peer_why["method"], "name")
            self.assertFalse(self.fallback(name="does not hold it"))

    def test_once_it_can_be_checked_again_what_came_before_does_not_count(self):
        """Un «sock_diag: timed out» suelto, o unix_diag que faltaba y se cargó: la vuelta siguiente que sí se comprueba
        quita lo de antes, y la vía es la de ahora (doctor no se queda en FAIL)."""
        with mock.patch.dict(self.sp._peer_why, {"last": "unverifiable: sock_diag: timed out", "said": True,
                                                 "method": "name"}, clear=True):
            self.assertTrue(self.verified())
            self.assertNotIn("last", self.sp._peer_why)
            self.assertNotIn("said", self.sp._peer_why)
            self.assertEqual(self.sp._peer_why["method"], "exact")

    def test_without_unix_diag_nor_a_name_only_what_systemd_designates_by_its_pidfd(self):
        noname = peerid.Unverifiable("pidfd_getfd: EPERM")
        with mock.patch.dict(self.sp._peer_why, {}, clear=True):
            self.assertTrue(self.fallback(name_raises=noname, unit_role=True))
            self.assertEqual(self.sp._peer_why["method"], "pidfd")
            self.assertFalse(self.fallback(name_raises=noname, unit_role=False), "otro papel, no")
            self.assertIn("unix_diag", self.sp._peer_why["last"])
            self.assertFalse(self.fallback(name_raises=noname, unit_role=True, supported=False), "sin SO_PEERPIDFD, no")
            self.assertFalse(self.fallback(name_raises=noname, unit_role=True, alive=False), "ya no vive, no")

    def test_when_its_descriptors_cannot_be_looked_at_it_is_said_and_no_other_way_is_tried(self):
        why = "unverifiable: pidfd_getfd: another file where its socket was"
        with mock.patch.dict(self.sp._peer_why, {}, clear=True):
            self.assertFalse(self.fallback(name=why, unit_role=True))
            self.assertEqual(self.sp._peer_why["last"], why)
        with mock.patch.dict(self.sp._peer_why, {}, clear=True), \
                mock.patch.object(peerid, "holds_by_name", side_effect=AssertionError), \
                mock.patch.object(peerid, "pidfd_pid", lambda fd: 500), \
                mock.patch.object(peerid, "holds", lambda conn, fd, cloexec=False: why), mock.patch("sys.stdout"):
            self.assertFalse(self.sp._conn_verified(object(), 9, 500, unit_role=True))
            self.assertEqual(self.sp._peer_why["last"], why)

    def test_what_systemd_designates_asks_so(self):
        calls = []
        with mock.patch.object(self.sp, "_conn_verified",
                               lambda c, fd, pid, cloexec=False, unit_role=False: calls.append(unit_role) or True), \
                mock.patch.object(self.sp, "_procs_of", lambda unit: [500]):
            self.sp._PEER.cur, self.sp._PEER.seen = (500, 9, "conn"), {}
            self.assertTrue(self.sp.is_service(500))
        self.assertEqual(calls, [True])

    def test_the_roles_are_checked_on_the_connection_being_answered(self):
        calls = []
        with mock.patch.object(self.sp, "_conn_verified", lambda c, fd, pid, cloexec=False, unit_role=False:
                               calls.append((c, fd, pid, cloexec)) or False):
            self.assertTrue(self.sp._peer_ok(500), "fuera de una conexión del gate, lo de siempre")
            self.sp._PEER.cur, self.sp._PEER.seen = (500, 9, "conn"), {}
            self.assertTrue(self.sp._peer_ok(501), "otro pid que el de la conexión: no es quien habla")
            self.assertFalse(self.sp._peer_ok(500, cloexec=True))
            self.assertFalse(self.sp._peer_ok(500, cloexec=True), "lo comprobado vale para el resto de la petición")
            self.sp._PEER.seen = {}
            self.assertFalse(self.sp._peer_ok(500, cloexec=True), "y no más")
        self.assertEqual(calls, [("conn", 9, 500, True)] * 2)

    def test_inside_a_connection_no_pidfd_is_opened_by_the_number(self):
        from arx.modules import opwrites
        opened = []
        with mock.patch.object(opwrites, "_pidfd", lambda pid: opened.append(pid) or 11), \
                mock.patch.object(opwrites, "audit_ids", lambda pid: (1000, 5)):
            self.sp._PEER.cur = (500, None, "conn")
            self.assertIsNone(self.sp._session_of(500, None))
            self.assertFalse(self.sp._pid_still(500, None))
        self.assertEqual(opened, [])

    def test_the_guardian_only_through_its_own_connection(self):
        self.sp._PEER.cur, self.sp._PEER.seen = (500, 9, "conn"), None     # sin lo comprobado en otra petición
        with mock.patch.object(self.sp, "_procs_of", lambda unit: [500, 600]):
            with mock.patch.object(self.sp, "_conn_verified", lambda *a, **kw: True):
                self.assertTrue(self.sp.is_service(500))
            with mock.patch.object(self.sp, "_conn_verified", lambda *a, **kw: False):
                self.assertFalse(self.sp.is_service(500))
            self.assertFalse(self.sp.is_service(600), "sus hijos no hablan por él")

    def test_a_channel_of_a_device_needs_close_on_exec(self):
        k = self.sp.Keeper.__new__(self.sp.Keeper)
        k._tl = mock.Mock(peer=(500, 9, "conn"))
        got = []
        with mock.patch("signal.pidfd_send_signal", lambda fd, sig: None, create=True), \
                mock.patch.object(self.sp, "_conn_verified", lambda c, fd, pid, cloexec=False: got.append(cloexec) or True):
            self.assertTrue(k._peer_is(500))
        self.assertEqual(got, [True])

    def doctor(self, how, status=None):
        from arx.modules import doctor
        with mock.patch.object(doctor.sys, "platform", "linux"), \
                mock.patch.object(peerid, "method", lambda: how), \
                mock.patch.object(self.sp, "ask_gate", lambda req, **kw: status or {}):
            return doctor, doctor.check_peer_identity({})

    def test_doctor_says_how_it_is_checked_and_when_it_cannot_be(self):
        doctor, got = self.doctor("exact")
        self.assertEqual(got["status"], doctor.OK)
        doctor, got = self.doctor("read-only")
        self.assertEqual(got["status"], doctor.OK)
        self.assertIn("ptrace_scope=3", got["detail"])
        doctor, got = self.doctor("name")
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("modprobe unix_diag", got["fix"])
        doctor, got = self.doctor("exact", {"peer_method": "pidfd"})
        self.assertEqual(got["status"], doctor.WARN)
        doctor, got = self.doctor("none")
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("reinicia el servidor", got["fix"])
        doctor, got = self.doctor("exact", {"peer_why": "unverifiable: pidfd_getfd: EPERM"})
        self.assertEqual(got["status"], doctor.FAIL, "lo último que no se pudo comprobar, aunque el propio sí")
        self.assertIn("pidfd_getfd: EPERM", got["detail"])
        doctor, got = self.doctor("exact", {"peer_why": None, "peer_refused": {"gone": 3}})
        self.assertEqual(got["status"], doctor.OK, "un cliente que se fue no es un problema")


class TheReadOnlyWay(unittest.TestCase):
    """Sin pidfd_getfd (ptrace_scope=3): el descriptor es un socket unix, el único con ese inodo, y su par es el mío."""

    def run_ro(self, proto=b"UNIX-STREAM", socks=None, link="socket:[200]", ce=True, cands=(5,), pid=500):
        with mock.patch.object(peerid, "_sockprotoname", lambda p, n: proto), \
                mock.patch.object(peerid, "diag_all", lambda timeout=0: {200: [100]} if socks is None else socks), \
                mock.patch.object(peerid, "_readlink_fd", lambda p, n: link), \
                mock.patch.object(peerid, "_cloexec", lambda p, n: ce), \
                mock.patch.object(peerid, "pidfd_pid", lambda fd: pid), \
                mock.patch.object(peerid, "alive", lambda fd: True):
            return peerid.holds_read_only(9, 500, 100, 200, list(cands) if cands is not None else None, cloexec=True)

    def test_it_holds_it(self):
        self.assertIsNone(self.run_ro())
        self.assertIsNone(self.run_ro(proto=b"UNIX"))

    def test_not_a_unix_socket_two_with_that_number_or_another_peer(self):
        self.assertEqual(self.run_ro(proto=b"TCP"), "does not hold it")
        self.assertEqual(self.run_ro(proto=None), "does not hold it")
        self.assertEqual(self.run_ro(socks={200: [100, 300]}), "does not hold it", "dos con ese número")
        self.assertEqual(self.run_ro(socks={200: [300]}), "does not hold it")

    def test_changed_while_looking_close_on_exec_and_gone(self):
        self.assertEqual(self.run_ro(link="socket:[201]"), "does not hold it")
        self.assertEqual(self.run_ro(ce=False), "not close-on-exec")
        self.assertEqual(self.run_ro(pid=None), "gone")

    def test_without_proc_it_cannot_be_checked(self):
        with self.assertRaises(peerid.Unverifiable):
            self.run_ro(cands=None)


class TheProtocolOfADescriptor(unittest.TestCase):
    """Un proceso cambia lo que tiene en un número cuando quiere: lo que se mira y se lee es lo que se abrió."""

    def proto(self, there, risky=False, call=lambda: peerid._sockprotoname(500, 5)):
        """(lo que dice de /proc/500/fd/5 si al abrirlo está `there`; las rutas a las que se pidió el xattr)."""
        real, asked, opened = os.open, [], []

        def open_(path, flags, *a, **k):
            if path != "/proc/500/fd/5":
                return real(path, flags, *a, **k)
            if there is None:
                raise OSError(errno.ENOENT, "x")
            opened.append(os.dup(there))
            return opened[-1]

        def getxattr(path, name):
            asked.append((path.rpartition("/")[0], int(path.rpartition("/")[2]) in opened, name))
            return b"UNIX-STREAM\0"
        with mock.patch.object(peerid.os, "open", open_), mock.patch.object(peerid.os, "getxattr", getxattr, create=True), \
                mock.patch.object(fusefence, "fd_risky", lambda fd, pid=None: risky and (fd, pid) == (opened[-1], 500)):
            got = call()
        for fd in opened:
            with self.assertRaises(OSError):       # cerrado
                os.fstat(fd)
        return got, asked

    def test_a_socket(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.assertEqual(self.proto(a.fileno()), (b"UNIX-STREAM", [("/proc/self/fd", True, "system.sockprotoname")]))

    def test_another_thing_in_its_place_is_not_asked(self):
        """Entre leer el enlace («socket:[…]») y abrirlo hay ya otra cosa en ese número."""
        with tempfile.TemporaryFile() as f:
            for risky in (True, False):            # un fichero que sirve otro, o uno cualquiera
                self.assertEqual(self.proto(f.fileno(), risky), (None, []))
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.assertEqual(self.proto(a.fileno(), True), (None, []))
        self.assertEqual(self.proto(None), (None, []))

    def test_what_is_not_known_does_not_hold_it(self):
        with tempfile.TemporaryFile() as f, mock.patch.object(peerid, "diag_all", side_effect=AssertionError):
            self.assertEqual(self.proto(f.fileno(), True, lambda: peerid.holds_read_only(9, 500, 100, 200, [5], True)),
                             ("does not hold it", []))

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux: sockfs")
    def test_for_real(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        before = len(os.listdir("/proc/self/fd"))
        self.assertTrue(peerid._sockprotoname(os.getpid(), a.fileno()).startswith(b"UNIX"))
        with tempfile.TemporaryFile() as f:
            self.assertIsNone(peerid._sockprotoname(os.getpid(), f.fileno()))
        self.assertIsNone(peerid._sockprotoname(os.getpid(), 9999))
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


def _dump_reply(socks):
    out = b""
    for ino, peer in socks:
        msg = struct.pack("=BBBBI", socket.AF_UNIX, socket.SOCK_STREAM, 1, 0, ino) + struct.pack("=Q", 1)
        msg += struct.pack("=HHI", 8, peerid.UNIX_DIAG_PEER, peer)
        out += struct.pack("=IHHII", 16 + len(msg), peerid.SOCK_DIAG_BY_FAMILY, 2, 2, 0) + msg
    return out + struct.pack("=IHHII", 20, peerid.NLMSG_DONE, 2, 2, 0) + bytes(4)


class TheDumpOfAllUnixSockets(unittest.TestCase):
    def test_every_socket_and_its_peer(self):
        nl = _NL(_dump_reply([(200, 100), (200, 300), (7, 0)]))
        with mock.patch.object(peerid.socket, "socket", nl), \
                mock.patch.object(peerid.socket, "AF_NETLINK", 16, create=True):
            self.assertEqual(peerid.diag_all(), {200: [100, 300], 7: [0]})
        flags = struct.unpack_from("=H", nl.sent[0], 6)[0]
        self.assertTrue(flags & peerid.NLM_F_DUMP)

    def test_without_unix_diag(self):
        nl = _NL(_diag_reply(0, 0, err=errno.ENOENT))
        with mock.patch.object(peerid.socket, "socket", nl), \
                mock.patch.object(peerid.socket, "AF_NETLINK", 16, create=True), \
                self.assertRaises(peerid.Unverifiable) as got:
            peerid.diag_all()
        self.assertEqual(str(got.exception), "unix_diag")


class TheName(unittest.TestCase):
    """Sin unix_diag. El socket del proceso, conectado a este gate (su par se llama como el mío, SO_PEERCRED dice que
    escucha este proceso) y con el extremo del gate abierto, recibe un nombre al azar si no lo tiene; con la cola de
    accept vacía, es el otro extremo de esta conexión si es la única abierta del gate cuyo par se llama así. No se
    escribe nada en ninguna conexión. Con sockets de verdad (en Linux, nombres abstractos; donde no los hay, de ruta en
    un temporal; quien escucha, donde no hay SO_PEERCRED, este proceso)."""

    def setUp(self):
        import tempfile
        import weakref
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        self.path = os.path.join(d, "g.sock")
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(8)
        self.addCleanup(self.srv.close)
        ps = [mock.patch.object(peerid, "SO_TYPE", socket.SO_TYPE),
              mock.patch.object(peerid, "_open", weakref.WeakSet()),
              mock.patch.object(peerid, "_servers", weakref.WeakSet()), mock.patch.dict(peerid._apart, clear=True)]
        if not sys.platform.startswith("linux"):
            ps += [mock.patch.object(peerid, "_is_socket", is_socket),
                   mock.patch.object(peerid, "NAME_PREFIX", os.fsencode(os.path.join(d, "arx-"))),
                   mock.patch.object(peerid, "_listener_pid", lambda s: os.getpid())]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)
        peerid.serving(self.srv)
        self.d = d

    def pair(self, bind=None, accept=True):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if bind:
            c.bind(bind)
        c.connect(self.path)
        self.addCleanup(c.close)
        if not accept:
            return c, None
        with peerid.accepting():                    # como el gate: el accept y apuntarla, juntos
            g, _ = self.srv.accept()
            peerid.track(g)
        self.addCleanup(g.close)
        return c, g

    def named(self, g, c):
        return peerid._named_peer(g, c.fileno(), g.getsockname(), socket.SOCK_STREAM, self.srv)

    def by_name(self, g, table, numbers):
        with mock.patch.object(peerid, "pidfd_pid", lambda fd: 500), mock.patch.object(peerid, "alive", lambda fd: True), \
                mock.patch.object(peerid, "_getfd", lambda pidfd, n: os.dup(table[n])), \
                mock.patch.object(peerid, "_cloexec", lambda pid, n: True), \
                mock.patch.object(peerid, "_socket_fds", lambda pid: list(numbers)):
            return peerid.holds_by_name(g, 9, cloexec=True)

    def quiet(self, *socks):
        for x in socks:
            x.setblocking(False)
            with self.assertRaises(BlockingIOError):
                x.recv(10)                          # nada escrito en ninguna

    def test_its_own_end(self):
        c, g = self.pair()
        self.assertTrue(self.named(g, c))
        self.assertTrue(peerid._ours(c.getsockname()))
        self.assertTrue(self.named(g, c), "y otra vez, con el nombre que ya tiene")
        self.quiet(c, g)

    def test_two_connections_of_the_same_process_neither_is_refused(self):
        c1, g1 = self.pair()
        c2, g2 = self.pair()
        table = {3: c2.fileno(), 4: c1.fileno()}
        self.assertFalse(self.named(g1, c2))
        before = len(os.listdir("/dev/fd"))
        self.assertIsNone(self.by_name(g1, table, [3, 4]))
        self.assertIsNone(self.by_name(g2, table, [3, 4]))
        self.assertEqual(len(os.listdir("/dev/fd")), before, "lo cogido se suelta")
        self.quiet(c1, g1, c2, g2)

    def test_another_thing_in_its_place(self):
        c, g = self.pair()
        with tempfile.TemporaryFile() as f:
            table = {3: f.fileno(), 4: c.fileno()}
            self.assertIsNone(self.by_name(g, table, [3, 4]))
            self.assertEqual(self.by_name(g, table, [3]), "does not hold it")
            with mock.patch.object(fusefence, "fd_risky", lambda fd, pid=None: pid == 500):
                self.assertEqual(self.by_name(g, table, [3, 4]), "does not hold it")
            ((_who, left),) = peerid._apart.items()
            self.assertEqual(os.fstat(left).st_ino, os.fstat(f.fileno()).st_ino, "abierto")
            os.close(left)
            self.assertTrue(self.by_name(g, table, [4]).startswith("unverifiable: "))

    def test_at_the_same_time_from_two_threads(self):
        c1, g1 = self.pair()
        c2, g2 = self.pair()
        table = {3: c2.fileno(), 4: c1.fileno()}
        bad = []
        with mock.patch.object(peerid, "pidfd_pid", lambda fd: 500), mock.patch.object(peerid, "alive", lambda fd: True), \
                mock.patch.object(peerid, "_getfd", lambda pidfd, n: os.dup(table[n])), \
                mock.patch.object(peerid, "_socket_fds", lambda pid: [3, 4]):
            def run(g):
                for _ in range(100):
                    got = peerid.holds_by_name(g, 9)
                    if got is not None:
                        bad.append(got)
            ts = [threading.Thread(target=run, args=(g,)) for g in (g1, g2)]
            [t.start() for t in ts]
            [t.join(60) for t in ts]
        self.assertEqual(bad, [])

    def test_a_name_of_its_own_is_as_good_while_it_is_the_only_one(self):
        c, g = self.pair(bind=os.path.join(self.d, "own"))
        self.assertTrue(self.named(g, c))

    def test_two_open_connections_whose_ends_have_that_name_is_no(self):
        """Otro espacio de red puede repetir un nombre abstracto: repetido son dos, y entonces no."""
        c, g = self.pair()
        self.assertTrue(self.named(g, c))

        class Twin:
            def fileno(self):
                return 99

            def getpeername(self):
                return c.getsockname()
        twin = Twin()
        peerid._open.add(twin)
        self.assertFalse(self.named(g, c))

    def test_its_true_connection_closed_while_counting_leaves_no_twin_alone(self):
        """El gate cierra la conexión de verdad de ese socket mientras se espera a la cola: ya no cuenta, y un doble con
        el mismo nombre quedaría como único; su extremo, mirado otra vez después de contar, ya está cerrado: no."""
        c, g = self.pair()
        self.assertTrue(self.named(g, c))
        twin_c, twin_g = self.pair()

        class Twin:
            def fileno(self):
                return 98

            def getpeername(self):
                return c.getsockname()
        real = peerid._queue_empty

        def closing(srv):
            g.close()                               # la de verdad se cierra justo antes de contar
            return real(srv)
        twin = Twin()                               # la conexión que se comprueba: su par se llama como `c`
        name_of = peerid._peer_name
        with mock.patch.object(peerid, "_queue_empty", closing), \
                mock.patch.object(peerid, "_peer_name", lambda x: peerid._raw(c.getsockname()) if x is twin else
                                  name_of(x)):
            self.assertFalse(peerid._named_peer(twin, c.fileno(), self.srv.getsockname(), socket.SOCK_STREAM,
                                                self.srv))
        _ = twin_c, twin_g

    def test_with_something_waiting_to_be_accepted_it_waits_and_then_no(self):
        c, g = self.pair()
        self.pair(accept=False)                     # en la cola: no está entre las apuntadas
        with mock.patch.object(peerid, "QUEUE_WAIT_S", 0.01):
            self.assertFalse(self.named(g, c))

    def test_connected_to_another_that_listens_or_with_the_gates_end_closed(self):
        c, g = self.pair()
        with mock.patch.object(peerid, "_listener_pid", lambda s: os.getpid() + 1):
            self.assertFalse(self.named(g, c), "conectado a otro que escucha con la misma ruta")
        with mock.patch.object(peerid, "_end_open", lambda s: False):
            self.assertFalse(self.named(g, c), "el extremo del gate ya se cerró")
        c3, g3 = self.pair()
        g3.close()
        self.assertFalse(peerid._end_open(c3), "de verdad: cerrado el del gate, POLLHUP")
        self.assertTrue(peerid._end_open(c))

    def test_not_connected_to_the_gate_listening_or_another_type(self):
        c, g = self.pair()
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.assertFalse(self.named(g, a))
        self.assertFalse(peerid._named_peer(g, self.srv.fileno(), g.getsockname(), socket.SOCK_STREAM, self.srv))
        dg = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(dg.close)
        self.assertFalse(peerid._named_peer(g, dg.fileno(), g.getsockname(), socket.SOCK_STREAM, self.srv))

    def test_without_pidfd_getfd_or_without_its_listening_socket_it_cannot_be_done(self):
        c, g = self.pair()

        def getfd(pidfd, n):
            raise OSError(errno.EPERM, "EPERM")
        with mock.patch.object(peerid, "pidfd_pid", lambda fd: 500), mock.patch.object(peerid, "alive", lambda fd: True), \
                mock.patch.object(peerid, "_socket_fds", lambda pid: [4]), mock.patch.object(peerid, "_getfd", getfd):
            with self.assertRaises(peerid.Unverifiable):
                peerid.holds_by_name(g, 9)
            peerid._servers.discard(self.srv)
            with self.assertRaises(peerid.Unverifiable):
                peerid.holds_by_name(g, 9)

    def test_only_our_names(self):
        self.assertTrue(peerid._ours(peerid.NAME_PREFIX + b"0" * peerid.NAME_HEX))
        self.assertFalse(peerid._ours(peerid.NAME_PREFIX + b"0" * (peerid.NAME_HEX - 1)))
        self.assertFalse(peerid._ours(peerid.NAME_PREFIX + b"Z" * peerid.NAME_HEX))
        self.assertFalse(peerid._ours(b"/run/other.sock"))
        self.assertFalse(peerid._ours(""))


class HowItIsCheckedHere(unittest.TestCase):
    def test_the_way_for_each_kernel(self):
        for diag, yama, want in ((True, 1, "exact"), (True, 3, "read-only"), (False, 1, "name"), (False, 3, "none"),
                                 (True, None, "exact")):
            with mock.patch.object(peerid, "_diag_answers", lambda timeout=0, d=diag: d), \
                    mock.patch.object(peerid, "yama_scope", lambda y=yama: y):
                self.assertEqual(peerid.method(), want, (diag, yama))


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0, "en Linux, como root (la CI root)")
class OnARealKernel(unittest.TestCase):
    """Un hijo que conecta él mismo al socket que escucha (en un socketpair el par es quien lo creó: con SO_PEERPIDFD,
    el pidfd sería el de la prueba, no el del hijo)."""

    def child(self, code):
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        path = os.path.join(d, "g.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)
        self.addCleanup(srv.close)
        child = subprocess.Popen([sys.executable, "-c", code, path], stdin=subprocess.PIPE)
        self.addCleanup(child.wait, 20)
        self.addCleanup(child.stdin.close)
        srv.settimeout(20)
        peerid.serving(srv)
        with peerid.accepting():                    # como el gate
            conn, _ = srv.accept()
            peerid.track(conn)
        self.addCleanup(conn.close)
        conn.settimeout(20)
        self.assertEqual(conn.recv(2), b"ok")
        pid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
        fd, why = peerid.peer_pidfd(conn, pid)
        self.assertIsNotNone(fd, why)
        self.addCleanup(os.close, fd)
        self.assertEqual(peerid.pidfd_pid(fd), child.pid, "el pidfd es el del hijo que conectó")
        return conn, fd

    def test_a_child_that_holds_its_end(self):
        conn, fd = self.child("import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
                              "s.send(b'ok'); sys.stdin.read()")
        self.assertIsNone(peerid.holds(conn, fd), "lo tiene")
        self.assertIsNone(peerid.holds(conn, fd, cloexec=True), "el suyo, con close-on-exec (el de Python)")

    def test_by_the_name_without_sock_diag(self):
        """Lo de sin unix_diag, en el núcleo: bind abstracto sobre el socket conectado del hijo, y el par de esta conexión
        se llama así."""
        conn, fd = self.child("import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
                              "s.send(b'ok'); sys.stdin.read()")
        self.assertIsNone(peerid.holds_by_name(conn, fd), "lo tiene")
        self.assertTrue(peerid._ours(conn.getpeername()), "y su extremo, sin nombre, recibió uno de los nuestros")
        self.assertIsNone(peerid.holds_by_name(conn, fd, cloexec=True))

    def test_one_that_keeps_it_across_an_exec_is_not_close_on_exec(self):
        conn, fd = self.child("import os, socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
                              "s.set_inheritable(True); s.send(b'ok'); "
                              "os.execv(sys.executable, [sys.executable, '-c', 'import sys; sys.stdin.read()'])")
        import time
        time.sleep(1.0)                             # el exec, hecho
        self.assertIsNone(peerid.holds(conn, fd), "lo tiene, heredado a través del exec")
        self.assertEqual(peerid.holds(conn, fd, cloexec=True), "not close-on-exec")


if __name__ == "__main__":
    unittest.main()

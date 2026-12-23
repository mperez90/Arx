"""0.1.2 · V1: quién está de verdad al otro lado de una conexión del gate (arx.modules.peerid).

La identidad es el pidfd de la conexión (el de connect; donde el núcleo no lo da, uno abierto al aceptar), nunca el número
de pid. Que ese proceso tenga AHORA el otro extremo se comprueba sobre el descriptor que se le coge (pidfd_getfd): su
cookie y sock_diag exacto en los dos sentidos; el número de inodo de /proc solo elige candidatos. Close-on-exec cuando se
pide. Sin con qué comprobarlo, no (Unverifiable), y nunca se vuelve al número.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import socket  # noqa: E402
import stat  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import peerid  # noqa: E402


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

    def test_without_it_in_the_kernel_one_opened_when_accepting(self):
        from arx.modules import opwrites
        with mock.patch.object(opwrites, "_pidfd", lambda pid: 11):
            for err in (errno.ENOPROTOOPT, errno.EINVAL, errno.EOPNOTSUPP, 92):
                self.assertEqual(peerid.peer_pidfd(_Conn(err=err), 1234), (11, None), err)
        for bad in (None, -1):
            with mock.patch.object(opwrites, "_pidfd", lambda pid, b=bad: b):
                self.assertEqual(peerid.peer_pidfd(_Conn(err=errno.ENOPROTOOPT), 1234), (None, "pidfd_open"))

    def test_if_the_kernel_gives_it_and_it_fails_there_is_none(self):
        """El que conectó ya no existe: el número es ya de otro; no se abre por número."""
        from arx.modules import opwrites
        opened = []
        with mock.patch.object(opwrites, "_pidfd", lambda pid: opened.append(pid) or 11):
            fd, why = peerid.peer_pidfd(_Conn(err=errno.ESRCH), 1234)
        self.assertEqual((fd, opened), (None, []))
        self.assertIn("ESRCH", why)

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
    def diag(self, reply=None, fail=None, ino=100, ck=7):
        nl = _NL(reply, fail)
        with mock.patch.object(peerid.socket, "socket", nl), \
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
        return [mock.patch.object(peerid, "pidfd_pid", lambda fd: self.pid),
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


class TheProcessHoldsTheOtherEndNow(unittest.TestCase):
    MINE, MY_CK, THEIRS, THEIR_CK = 100, 7, 200, 8

    def peers(self):
        return {(self.MINE, self.MY_CK): self.THEIRS, (self.THEIRS, self.THEIR_CK): self.MINE}

    def test_it_holds_it(self):
        p = _Proc({5: (self.THEIRS, self.THEIR_CK, True)}, self.peers())
        self.assertIsNone(p.holds())
        self.assertTrue(all(fd in p.closed for fd in p.got), "lo cogido se suelta")

    def test_the_same_number_but_another_socket_is_not_it(self):
        """Hueco A: el número de inodo de /proc no identifica (32 bits, todas las familias): decide la cookie."""
        p = _Proc({5: (self.THEIRS, 99, True)}, self.peers())
        self.assertEqual(p.holds(), "does not hold it")

    def test_it_must_be_close_on_exec_when_asked(self):
        """Hueco B: conectar, dejar una copia a otro y hacer exec del programa bueno: esa copia no lleva close-on-exec."""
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

    def test_without_permission_or_the_call_it_cannot_be_checked(self):
        for err in (errno.EPERM, errno.EACCES, errno.ENOSYS):
            with self.assertRaises(peerid.Unverifiable, msg=err):
                _Proc({5: (self.THEIRS, self.THEIR_CK, True)}, self.peers(), getfd_err=err).holds()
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
        self.assertFalse(self.verified(pidfd=None))
        self.assertEqual(self.sp._peer_why["last"], "no pidfd")
        self.assertFalse(self.verified(of=501))
        self.assertEqual(self.sp._peer_why["last"], "another process")
        self.assertFalse(self.verified(holds="does not hold it"))
        self.assertEqual(self.sp._peer_why["last"], "does not hold it")

    def test_without_how_to_check_it_no_and_it_is_said(self):
        self.assertFalse(self.verified(raises=peerid.Unverifiable("sock_diag: x")))
        self.assertIn("unverifiable", self.sp._peer_why["last"])
        self.assertFalse(self.verified(raises=RuntimeError("x")))

    def test_the_roles_are_checked_on_the_connection_being_answered(self):
        calls = []
        with mock.patch.object(self.sp, "_conn_verified",
                               lambda c, fd, pid, cloexec=False: calls.append((c, fd, pid, cloexec)) or False):
            self.assertTrue(self.sp._peer_ok(500), "fuera de una conexión del gate, lo de siempre")
            self.sp._PEER.cur = (500, 9, "conn")
            self.assertTrue(self.sp._peer_ok(501), "otro pid que el de la conexión: no es quien habla")
            self.assertFalse(self.sp._peer_ok(500, cloexec=True))
        self.assertEqual(calls, [("conn", 9, 500, True)])

    def test_the_guardian_only_through_its_own_connection(self):
        self.sp._PEER.cur = (500, 9, "conn")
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

    def test_doctor_says_when_it_cannot_be_checked(self):
        from arx.modules import doctor
        with mock.patch.object(doctor.sys, "platform", "linux"), \
                mock.patch.object(peerid, "available", lambda: "sock_diag: EPROTONOSUPPORT"), \
                mock.patch.object(self.sp, "ask_gate", lambda req, **kw: {}):
            got = doctor.check_peer_identity({})
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("EPROTONOSUPPORT", got["detail"])
        self.assertIn("modprobe unix_diag", got["fix"])
        with mock.patch.object(doctor.sys, "platform", "linux"), \
                mock.patch.object(peerid, "available", lambda: None), \
                mock.patch.object(self.sp, "ask_gate", lambda req, **kw: {"peer_why": "not close-on-exec"}):
            got = doctor.check_peer_identity({})
        self.assertEqual(got["status"], doctor.OK)
        self.assertIn("not close-on-exec", got["detail"])


@unittest.skipUnless(sys.platform.startswith("linux") and peerid.available() is None, "con un núcleo que lo dé")
class OnARealKernel(unittest.TestCase):
    def test_a_child_that_holds_its_end_and_one_that_passed_it_on(self):
        import subprocess
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(a.close)
        child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE,
                                 pass_fds=(b.fileno(),))
        self.addCleanup(child.wait, 20)
        self.addCleanup(child.stdin.close)
        b.close()
        fd, why = peerid.peer_pidfd(a, child.pid)
        self.assertIsNotNone(fd, why)
        self.addCleanup(os.close, fd)
        self.assertIsNone(peerid.holds(a, fd), "lo tiene (heredado)")
        self.assertEqual(peerid.holds(a, fd, cloexec=True), "not close-on-exec", "heredado: sin close-on-exec")


if __name__ == "__main__":
    unittest.main()

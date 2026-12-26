"""Arx · núcleo: lo que se ejecuta y cómo se comporta.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, _settled, legacy_signals, setUpModule, tearDownModule  # noqa: E402,F401
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class ExecFanWatchTests(unittest.TestCase):
    """B59: fanotify retiene el exec solo hasta capturar su identidad; siempre lo deja continuar."""

    def setUp(self):
        _isolate(self)
        from arx.modules import execfanwatch
        self.x = execfanwatch
        self.old_state = dict(self.x._state)
        self.old_use_posix_spawn = getattr(self.x.subprocess, "_USE_POSIX_SPAWN", False)
        self.addCleanup(setattr, self.x.subprocess, "_USE_POSIX_SPAWN", self.old_use_posix_spawn)
        self.old_use_vfork = getattr(self.x.subprocess, "_USE_VFORK", True)
        self.addCleanup(setattr, self.x.subprocess, "_USE_VFORK", self.old_use_vfork)
        self.x._snapshots.clear()
        self.x._state.update(running=True, fd=10, captured=0, dropped=0, expired=0, superseded=0,
                             overflow=0, late=0, errors=0, responses=0)
        self.addCleanup(self.x._snapshots.clear)
        self.addCleanup(self.x._state.update, self.old_state)
        self.addCleanup(self.x._state.clear)

    def test_permission_is_allowed_and_every_fd_is_closed_when_capture_fails(self):
        import struct
        with mock.patch.object(self.x, "_snapshot", side_effect=OSError("gone")), \
                mock.patch.object(self.x.os, "write", return_value=8) as write, \
                mock.patch.object(self.x.os, "close") as close:
            self.x._permission(10, 7, 4242, "")
        write.assert_called_once_with(10, struct.pack("=iI", 7, self.x.FAN_ALLOW))
        close.assert_called_once_with(7)
        self.assertEqual(self.x._state["errors"], 1)

    def test_two_execs_of_one_process_are_correlated_by_the_kernel_timestamp(self):
        first = {"pid": 4242, "start": 777, "exe": "/usr/bin/first", "_captured_ns": 100}
        second = {"pid": 4242, "start": 777, "exe": "/usr/bin/second", "_captured_ns": 200}
        self.x._store(first)
        self.x._store(second)
        self.assertEqual(self.x.recover(4242, "", 150)["exe"], "/usr/bin/first")
        self.assertEqual(self.x.recover(4242, "", 250)["exe"], "/usr/bin/second")
        self.assertIsNone(self.x.recover(4242, "", 300))

    def test_the_elf_loader_belongs_to_the_exec_not_to_a_later_reexec(self):
        """Linux abre primero el binario y después su cargador antes de emitir un solo EXEC netlink."""
        rows = ((100, "/tmp/arx-b59-first"), (110, "/usr/lib/ld-linux.so.2"))
        for captured, exe in rows:
            self.x._store({"pid": 4242, "start": 777, "exe": exe, "_captured_ns": captured})
        first, later = self.x.claim(4242, "", 150)
        self.assertEqual(first["exe"], "/tmp/arx-b59-first")
        self.assertFalse(later)
        self.assertFalse(self.x.has_later(first))
        for captured, exe in ((200, "/tmp/arx-b59-final"), (210, "/usr/lib/ld-linux.so.2")):
            self.x._store({"pid": 4242, "start": 777, "exe": exe, "_captured_ns": captured})
        second, later = self.x.claim(4242, "", 250)
        self.assertEqual(second["exe"], "/tmp/arx-b59-final")
        self.assertFalse(later)
        self.assertEqual(len(self.x._snapshots), 0)

    def test_claim_marks_a_later_reexec_even_of_the_same_executable(self):
        first = {"pid": 4242, "start": 777, "exe": "/usr/bin/same", "_captured_ns": 100}
        second = {"pid": 4242, "start": 777, "exe": "/usr/bin/same", "_captured_ns": 200}
        self.x._store(first)
        self.x._store(second)
        claimed, later = self.x.claim(4242, "", 150)
        self.assertEqual(claimed["exe"], "/usr/bin/same")
        self.assertTrue(later)
        self.assertTrue(self.x.has_later(claimed))
        self.assertEqual(self.x.recover(4242, "", 250)["exe"], "/usr/bin/same")

    def test_a_live_description_retires_snapshots_it_has_already_superseded(self):
        self.x._store({"pid": 4242, "start": 777, "exe": "/usr/bin/old", "_captured_ns": 100})
        self.x._store({"pid": 4242, "start": 777, "exe": "/usr/bin/new", "_captured_ns": 200})
        self.x.discard_through(4242, 777, 150)
        self.assertEqual(self.x.recover(4242, "", 250)["exe"], "/usr/bin/new")

    def test_the_snapshot_queue_has_a_hard_bound(self):
        with mock.patch.object(self.x, "MAX_SNAPSHOTS", 2):
            for n in range(5):
                self.x._store({"pid": 4000 + n, "start": 1, "exe": "/bin/x", "_captured_ns": n})
        self.assertEqual(len(self.x._snapshots), 2)
        self.assertEqual(self.x._state["dropped"], 3)

    def test_a_failed_permission_response_closes_the_whole_group(self):
        with mock.patch.object(self.x.os, "write", return_value=0), \
                mock.patch.object(self.x, "_close") as close:
            self.assertFalse(self.x._respond(10, 7))
        close.assert_called_once_with(10)
        self.assertEqual(self.x._state["late"], 1)

    def test_an_unexpected_listener_exit_also_closes_the_group(self):
        ready = self.x.threading.Event()
        order = []
        with mock.patch.object(self.x, "_mark_mounts", return_value=(["/"], [])) as mark, \
                mock.patch.object(self.x.select, "poll", side_effect=RuntimeError("reader died")), \
                mock.patch.object(self.x, "_close", side_effect=lambda fd: order.append(("close", fd))), \
                mock.patch.object(self.x.fanfd, "release", side_effect=lambda fd: order.append(("release", fd))):
            mark.side_effect = lambda libc, fd: self.x._state.update(marks=["/"], failed=[]) or (["/"], [])
            with self.assertRaises(RuntimeError):
                self.x._listen(None, 10, "", ready)
        mark.assert_called_once_with(None, 10)
        self.assertTrue(ready.is_set())
        self.assertEqual(order, [("close", 10), ("release", 10)])  # suelta el grupo y, después, su número

    def test_what_is_mounted_is_marked_at_once(self):
        """El núcleo lo dice en mountinfo; en una ráfaga, no más de una vez cada MARK_AGAIN_S."""
        for again, want in ((0.0, 3), (60.0, 1)):
            turns, x = [[(77, 2)], [(77, 2)], []], self.x

            class Poll:
                def register(self, *a):
                    pass

                def poll(self, _ms):
                    if not turns:
                        x._state["running"] = False
                        return []
                    return turns.pop(0)

            x._state.update(running=True, fd=10, marks=[], failed=[])
            with mock.patch.object(x, "_mark_mounts", return_value=(["/"], [])) as mark, \
                    mock.patch.object(x, "_mounts_notice", return_value=77), \
                    mock.patch.object(x.select, "poll", Poll), mock.patch.object(x, "MARK_AGAIN_S", again), \
                    mock.patch.object(x.os, "close") as close, mock.patch.object(x, "_close"), \
                    mock.patch.object(x.fanfd, "read") as read, mock.patch.object(x.fanfd, "release"):
                x._listen(None, 10, "", x.threading.Event())
            self.assertEqual(mark.call_count, want)
            close.assert_called_once_with(77)
            read.assert_not_called()                  # un montaje no es un exec

    def test_since_when_each_mount_is_marked(self):
        libc = mock.Mock()
        libc.fanotify_mark.return_value = 0
        self.x._state.update(running=True, fd=10)
        self.x._marked_at.clear()
        self.addCleanup(self.x._marked_at.clear)
        for now, mounts, want in ((5.0, ("8:1",), {"8:1": 5.0}), (9.0, ("8:1", "7:0"), {"8:1": 5.0, "7:0": 9.0}),
                                  (12.0, ("7:0",), {"7:0": 9.0})):
            with mock.patch.object(self.x, "_mounts", return_value=[(d, f"/{d}", "ext4") for d in mounts]), \
                    mock.patch.object(self.x.time, "monotonic", return_value=now):
                self.x._mark_mounts(libc, 10)
            self.assertEqual(self.x._marked_at, want)

    def test_start_delegates_marking_to_the_watched_listener_and_requests_nonblock(self):
        _perm = mock.patch("arx.modules.execfanwatch.PERMISSION", True)  # lo que prueba es el modo de permiso
        _perm.start()
        self.addCleanup(_perm.stop)
        class InlineThread:
            def __init__(self, target, args=(), name=None, daemon=None):
                self.target, self.args = target, args

            def start(self):
                self.target(*self.args)

        def listener(libc, fd, root, ready):
            self.x._state["marks"] = ["/"]
            ready.set()

        self.x._state.update(running=False, fd=-1, mode="off")
        libc = mock.Mock()
        libc.fanotify_init.return_value = 10
        with mock.patch.object(self.x, "_libc", return_value=libc), \
                mock.patch.object(self.x, "_mark_mounts") as mark, \
                mock.patch.object(self.x, "_listen", side_effect=listener), \
                mock.patch.object(self.x, "_watchdog"), \
                mock.patch.object(self.x.threading, "Thread", InlineThread):
            self.assertEqual(self.x.start(""), "full")
        libc.fanotify_init.assert_called_once_with(
            self.x.FAN_CLASS_CONTENT | self.x.FAN_CLOEXEC | self.x.FAN_NONBLOCK,
            os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
        mark.assert_not_called()

    def test_start_disables_gil_holding_posix_spawn_before_creating_the_group(self):
        """Un exec propio no puede esperar al listener mientras el padre retiene su GIL."""
        _perm = mock.patch("arx.modules.execfanwatch.PERMISSION", True)  # lo que prueba es el modo de permiso
        _perm.start()
        self.addCleanup(_perm.stop)
        class InlineThread:
            def __init__(self, target, args=(), name=None, daemon=None):
                self.target, self.args = target, args

            def start(self):
                self.target(*self.args)

        def listener(libc, fd, root, ready):
            self.x._state["marks"] = ["/"]
            ready.set()

        self.x._state.update(running=False, fd=-1, mode="off")
        libc = mock.Mock()
        # 3.10/3.11 llaman a vfork() con el GIL retenido (gh-104372, sin backport a 3.10): el mismo ciclo
        # que posix_spawn. Desde 3.12 vfork suelta el GIL y no hace falta renunciar a él.
        vfork_ok = sys.version_info >= (3, 12)
        libc.fanotify_init.side_effect = lambda *args: (
            self.assertFalse(self.x.subprocess._USE_POSIX_SPAWN)
            or self.assertEqual(self.x.subprocess._USE_VFORK, vfork_ok) or 10)
        with mock.patch.object(self.x.subprocess, "_USE_POSIX_SPAWN", True), \
                mock.patch.object(self.x.subprocess, "_USE_VFORK", True, create=True), \
                mock.patch.object(self.x, "_libc", return_value=libc), \
                mock.patch.object(self.x, "_listen", side_effect=listener), \
                mock.patch.object(self.x, "_watchdog"), \
                mock.patch.object(self.x.threading, "Thread", InlineThread):
            self.assertEqual(self.x.start(""), "full")
            self.assertFalse(self.x.subprocess._USE_POSIX_SPAWN)
        libc.fanotify_init.assert_called_once()

    def test_the_switch_is_the_one_this_python_reads(self):
        """No es una opción pública de subprocess: en cada versión de Python, sin ella no se usa posix_spawn, y con ella sí."""
        from arx.modules import gate
        sp = self.x.subprocess

        def spawned():
            with mock.patch.object(sp.os, "posix_spawn", wraps=os.posix_spawn) as spawn:
                self.assertEqual(sp.Popen([sys.executable, "-c", ""], close_fds=False).wait(60), 0)
            return spawn.called

        for off in (self.x._disable_gil_holding_spawn, gate._no_gil_holding_spawn):
            with self.subTest(off=off.__name__), mock.patch.object(sp, "_USE_POSIX_SPAWN", True):
                self.assertTrue(spawned())
                off()
                self.assertFalse(spawned())

    def test_by_default_it_only_notifies_and_never_holds_an_exec(self):
        """field-diag 46790517308: el permiso colgaba ubuntu-24.04 x64. Por defecto, notificación: ni retiene exec,
        ni watchdog que libere nada, ni renuncia a posix_spawn/vfork (lanzar un auxiliar vuelve a ser barato)."""
        class InlineThread:
            started = []

            def __init__(self, target, args=(), name=None, daemon=None):
                self.target, self.args, self.name = target, args, name

            def start(self):
                InlineThread.started.append(self.name)
                if self.name == "arx-exec-fan":
                    self.target(*self.args)

        def listener(libc, fd, root, ready):
            self.x._state["marks"] = ["/"]
            ready.set()

        self.assertFalse(self.x.PERMISSION)
        self.x._state.update(running=False, fd=-1, mode="off")
        libc = mock.Mock()
        libc.fanotify_init.return_value = 10
        with mock.patch.object(self.x.subprocess, "_USE_POSIX_SPAWN", True), \
                mock.patch.object(self.x, "_libc", return_value=libc), \
                mock.patch.object(self.x, "_listen", side_effect=listener), \
                mock.patch.object(self.x.threading, "Thread", InlineThread):
            self.assertEqual(self.x.start(""), "full")
            self.assertTrue(self.x.subprocess._USE_POSIX_SPAWN)
        libc.fanotify_init.assert_called_once_with(
            self.x.FAN_CLASS_NOTIF | self.x.FAN_CLOEXEC | self.x.FAN_NONBLOCK,
            os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
        self.assertEqual(InlineThread.started, ["arx-exec-fan"])  # sin watchdog
        self.assertEqual(self.x.status()["kind"], "notification")

    def test_marks_ask_for_notifications_by_default(self):
        libc = mock.Mock()
        libc.fanotify_mark.return_value = 0
        with mock.patch.object(self.x, "_mounts", return_value=[("dev", "/", "ext4")]):
            self.x._mark_mounts(libc, 10)
        self.assertEqual(libc.fanotify_mark.call_args[0][2], self.x.FAN_OPEN_EXEC)

    def test_a_notification_is_noted_and_its_fd_closed_without_answering(self):
        snap = {"pid": 4242, "start": 7, "exe": "/usr/bin/true", "unit": "system.slice/x.service",
                "_captured_ns": 1, "_root": ""}
        with mock.patch.object(self.x, "_snapshot", return_value=dict(snap)), \
                mock.patch.object(self.x, "_respond") as respond, \
                mock.patch.object(self.x.os, "close") as close:
            self.x._notified(7, 4242, "")
        respond.assert_not_called()
        close.assert_called_once_with(7)
        ev, _ = self.x.claim(4242, "", None)
        self.assertEqual(ev["exe"], "/usr/bin/true")

    def test_close_invalidates_the_fd_without_holding_the_lock_in_the_kernel(self):
        """Suelta el grupo (retire) sin liberar el número: eso solo lo hace el lector al salir (fanfd)."""
        with mock.patch.object(self.x.fanfd, "retire") as retire, \
                mock.patch.object(self.x.os, "close") as close:
            retire.side_effect = lambda fd: self.assertFalse(self.x._lock.locked())
            self.x._close(10)
        retire.assert_called_once_with(10)
        close.assert_not_called()
        self.assertFalse(self.x._state["running"])
        self.assertEqual(self.x._state["fd"], -1)

    def test_the_parser_rejects_wrong_versions_and_truncated_events(self):
        import struct
        good = struct.pack("=IBBHQii", 24, 3, 0, 24, self.x.FAN_OPEN_EXEC_PERM, 7, 4242)
        wrong = struct.pack("=IBBHQii", 24, 2, 0, 24, self.x.FAN_OPEN_EXEC_PERM, 7, 4242)
        truncated = struct.pack("=IBBHQii", 40, 3, 0, 24, self.x.FAN_OPEN_EXEC_PERM, 7, 4242)
        self.assertEqual(self.x.parse(good + wrong + truncated), [(self.x.FAN_OPEN_EXEC_PERM, 7, 4242)])

    def test_mount_discovery_includes_executable_tmpfs_and_rejects_noexec(self):
        text = (
            "36 25 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
            "37 36 0:25 / /dev/shm rw,nosuid,nodev - tmpfs shm rw\n"
            "38 36 0:26 / /run rw,nosuid,nodev,noexec - tmpfs run rw\n"
            "39 36 0:27 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
            "40 36 0:28 / /mnt/space\\040here rw,relatime - xfs /dev/sdb1 rw\n"
            # FUSE: un remoto colgado retiene al lector dentro de fanotify_mark/read, donde el watchdog no llega
            "41 36 0:46 / /mnt/remote rw,nosuid,nodev - fuse.sshfs host:/ rw,user_id=0\n"
            "42 36 0:47 / /mnt/gluster rw,relatime - fuse.glusterfs gl:/vol rw\n"
            "43 36 0:48 / /mnt/ntfs rw,relatime - fuseblk /dev/sdc1 rw\n")
        rows = self.x.discover_mounts(text)
        self.assertEqual([r[1] for r in rows], ["/", "/dev/shm", "/mnt/space here"])

    def test_a_stalled_reader_closes_the_group_and_degrades(self):
        self.x._state["last_progress"] = 1.0
        with mock.patch.object(self.x.time, "monotonic", return_value=20.0), \
                mock.patch.object(self.x, "_close") as close:
            close.side_effect = lambda fd: self.x._state.update(running=False, fd=-1)
            self.x._watchdog(10)
        close.assert_called_once_with(10)
        self.assertEqual(self.x._state["mode"], "degraded")

    def test_partial_mount_coverage_is_explicit(self):
        self.x._state.update(mode="partial", marks=["/"], failed=[{"path": "/dev/shm", "errno": 22}])
        status = self.x.status()
        self.assertEqual(status["mode"], "partial")
        self.assertEqual(status["failed"][0]["path"], "/dev/shm")


@_fakeproc.isolated
@legacy_signals
class ExecWatchTests(unittest.TestCase):
    """F18.2 (DEC#8): lo que lanzan los servicios, al instante; el patrón de xz en sshd, desde el día 1."""

    def setUp(self):
        _isolate(self)
        from arx import i18n
        from arx.modules import execwatch, profile, response
        self.x, self.p, self.r = execwatch, profile, response
        execwatch._declared.clear()
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        # los pids de los eventos fingidos (4242, 7001…) son de mentira: su entorno no puede salir del proceso que tenga
        # ese pid en esta máquina (en la CI, un python con el PATH de hostedtoolcache daba «entorno inyectado» a veces)
        self.injected_env = execwatch._injected_env
        p = mock.patch.object(execwatch, "_injected_env", lambda pid, start=None: [])
        p.start()
        self.addCleanup(p.stop)

    def _ev(self, **over):
        return {"pid": 4242, "start": 777, "exe": "/usr/bin/dash", "unit": "system.slice/ssh.service", "ppid": 900,
                "parent_exe": "/usr/sbin/sshd", "parent_title": "sshd: [accepted]", "parent_user": "root", "user": "root",
                **over}

    def test_exec_events_are_read_from_the_kernel_connector(self):
        import struct

        def msg(what, tgid):
            body = struct.pack("=IIIIHH", 1, 1, 0, 0, 24, 0) + struct.pack("=IIQ", what, 0, 0) + struct.pack("=II", tgid, tgid)
            return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body
        self.assertEqual(self.x.parse(msg(2, 4242) + msg(1, 5000) + msg(2, 4343)), [4242, 4343])  # 1 = fork: no
        self.assertEqual(self.x.parse(b"\x05\x00"), [])

    def test_the_xz_pattern_in_sshd(self):
        allowed = {"/usr/local/bin/akc"}
        self.assertTrue(self.x.sshd_preauth(self._ev(), allowed, sessions=True))
        for ev in (self._ev(exe="/usr/lib/openssh/sshd-session"), self._ev(exe="/usr/local/bin/akc"),
                   self._ev(parent_title="sshd: ana@pts/0"), self._ev(unit="system.slice/nginx.service"),
                   self._ev(parent_exe="/usr/lib/systemd/systemd-executor")):
            self.assertFalse(self.x.sshd_preauth(ev, allowed, sessions=True), ev)
        self.x._declared.clear()  # los casos de arriba comparten pid: el de akc lo dejó como declarado
        # sshd por socket, una instancia por conexión (Debian 13): también es sshd
        per_conn = self._ev(unit="system.slice/system-sshd.slice/sshd@48-3:22-2:3452379996.service",
                            parent_exe="/usr/lib/openssh/sshd-session", parent_title="/usr/lib/openssh/sshd-session -i -R")
        self.assertTrue(self.x.sshd_preauth(per_conn, allowed, sessions=True))
        self.assertTrue(self.x._SERVICE_RE.match(per_conn["unit"] + "/x"))
        # un comando declarado que es un script: el kernel ejecuta el intérprete con el script detrás
        self.assertFalse(self.x.sshd_preauth(self._ev(argv=["/bin/sh", "/usr/local/bin/akc", "ana"]), allowed, sessions=True))
        self.x._declared.clear()
        self.assertTrue(self.x.sshd_preauth(self._ev(argv=["sh", "-c", "evil", "/usr/local/bin/akc"]), allowed, sessions=True))
        # sin logind, solo con un título de antes de autenticar: lo de después (pam_motd en [priv]) no
        self.assertFalse(self.x.sshd_preauth(self._ev(parent_title="sshd: ana [priv]"), allowed, sessions=False))
        self.assertTrue(self.x.sshd_preauth(self._ev(parent_title="sshd: unknown [net]"), allowed, sessions=False))

    def _sshd_config(self, main, included=""):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "sshd_config.d"))
        open(os.path.join(d, "sshd_config"), "w").write(main)
        open(os.path.join(d, "sshd_config.d", "50-ldap.conf"), "w").write(included)
        p = mock.patch.object(self.x, "SSHD_CONFIG", os.path.join(d, "sshd_config"))
        p.start()
        self.addCleanup(p.stop)

    def test_commands_inside_match_blocks_and_includes_count(self):
        """A#6: `sshd -T` sin -C no ve un AuthorizedKeysCommand dentro de Match (LDAP, sssd)."""
        self._sshd_config("Include sshd_config.d/*.conf\nPasswordAuthentication no\n",
                          "Match Group ldapusers\n    AuthorizedKeysCommand \"/usr/bin/sss_ssh_authorizedkeys\" %u\n"
                          "    AuthorizedPrincipalsCommand=/usr/local/bin/principals %u\n"
                          "Match all\n    AuthorizedKeysCommand none\n")
        commands, sure = self.x.config_commands()
        self.assertEqual(commands, {"/usr/bin/sss_ssh_authorizedkeys", "/usr/local/bin/principals"})
        self.assertTrue(sure)

    def test_a_command_the_admin_just_added_counts_at_once(self):
        """Sin esperar al minuto de relectura: un login justo después no se congela."""
        self._sshd_config("Include sshd_config.d/*.conf\n")

        class R:
            returncode, stdout = 0, "port 22\n"
        with mock.patch.object(self.x.subprocess, "run", lambda *a, **k: R()), \
                mock.patch.object(self.p, "load", lambda: {}):
            self.assertNotIn("/usr/local/bin/akc", self.x.sshd_allowed(refresh=True))
            inc = os.path.join(os.path.dirname(self.x.SSHD_CONFIG), "sshd_config.d", "50-ldap.conf")
            open(inc, "w").write("Match Group staff\n  AuthorizedKeysCommand /usr/local/bin/akc %u\n")
            os.utime(inc, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
            self.assertIn("/usr/local/bin/akc", self.x.sshd_allowed())

    def test_a_new_file_in_an_included_directory_counts_at_once(self):
        """Lockout: un fichero NUEVO en sshd_config.d no cambiaba el mtime de nada ya leído."""
        self._sshd_config("Include sshd_config.d/*.conf\n")

        class R:
            returncode, stdout = 0, "port 22\n"
        d = os.path.join(os.path.dirname(self.x.SSHD_CONFIG), "sshd_config.d")
        with mock.patch.object(self.x.subprocess, "run", lambda *a, **k: R()), \
                mock.patch.object(self.p, "load", lambda: {}):
            self.x.sshd_allowed(refresh=True)
            open(os.path.join(d, "60-new.conf"), "w").write("Match Group g\n  AuthorizedKeysCommand /usr/local/bin/new %u\n")
            os.utime(d, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
            self.assertIn("/usr/local/bin/new", self.x.sshd_allowed(hot=True))

    def test_the_keys_command_user_covers_only_what_its_command_runs(self):
        """A#10: la carrera de una cadena de exec rápida la cubre el usuario de claves, pero solo con lo que su
        comando ejecuta: un root que cambie a ese usuario para lanzar una shell avisa (sin congelar)."""
        allowed = {"/usr/local/bin/akc-wrapper", "user:nobody", "akc:/usr/local/bin/akc-wrapper", "akc:/usr/bin/cat"}
        quiet = self._ev(exe="/usr/bin/cat", argv=["cat", "/etc/keys"], user="nobody")
        self.assertFalse(self.x.sshd_preauth(quiet, allowed, sessions=True))
        shell = self._ev(exe="/usr/bin/dash", argv=["sh", "-c", "id"], user="nobody", pid=5001)
        self.assertTrue(self.x.sshd_preauth(shell, allowed, sessions=True))
        self.assertTrue(shell.get("akc_unknown"))  # aviso, sin congelar
        root = self._ev(exe="/usr/bin/cat", argv=["cat", "/etc/keys"], user="root", pid=5002)
        self.assertTrue(self.x.sshd_preauth(root, allowed, sessions=True))
        self.assertFalse(root.get("akc_unknown"))  # root: la regla de siempre, congela
        self._sshd_config("Match Group g\n  AuthorizedKeysCommand /x %u\n  AuthorizedKeysCommandUser nobody\n"
                          "  AuthorizedPrincipalsCommandUser root\n")
        self.assertEqual(self.x.config_commands()[0], {"/x", "user:nobody"})  # root nunca

    def test_what_a_keys_command_script_runs_is_read_from_it(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        real, wrapper = os.path.join(d, "real"), os.path.join(d, "wrapper")
        open(real, "w").write("#!/bin/sh\nexec cat /etc/keys\n")
        open(wrapper, "w").write('#!/bin/sh\nLOG=x echo "$1" >> /tmp/log\nexec ' + real + ' "$@"\n')
        os.chmod(real, 0o755)
        os.chmod(wrapper, 0o755)
        found, named = self.x.script_commands(wrapper)
        self.assertIn(real, found)
        self.assertNotIn(os.path.realpath("/bin/sh"), found)  # su intérprete solo cuenta con el script
        self.assertTrue(any(os.path.basename(p) == "cat" for p in found))  # `exec cat`: en su proceso
        self.assertTrue(any(os.path.basename(p) == "echo" for p in named))  # lo demás, como hijo suyo
        self.assertFalse(any(os.path.basename(p) == "echo" for p in found))
        self.assertFalse(any(p.endswith("/etc/keys") for p in found | named))  # un argumento que no se ejecuta, no
        allowed = {"user:nobody"} | {f"akc:{p}" for p in found}
        quiet = self._ev(argv=["/bin/sh", wrapper, "ana"], user="nobody")
        self.assertFalse(self.x.sshd_preauth(quiet, allowed, sessions=True))
        for argv in (["sh"], ["sh", "-c", "id"], ["sh", "-c", "id", wrapper], ["sh", "-i"]):  # A#10: la shell suelta
            ev = self._ev(argv=argv, user="nobody", pid=6000)
            self.assertTrue(self.x.sshd_preauth(ev, allowed, sessions=True), argv)
            self.assertTrue(ev.get("akc_unknown"))
            self.assertIsNone(ev.get("akc_learn"))  # una shell sin script no se aprende
        other = self._ev(exe="/tmp/x", argv=["/tmp/x", wrapper], user="nobody", pid=6001)
        self.assertTrue(self.x.sshd_preauth(other, allowed, sessions=True))  # un programa cualquiera con el script detrás
        self.assertEqual(other["akc_learn"], os.path.realpath("/tmp/x"))

    def test_a_program_the_keys_command_only_names_is_never_a_direct_child_of_sshd(self):
        """DEC#15: lo que el script nombra sin `exec` corre como hijo suyo. Como hijo directo de sshd (una puerta
        trasera: setuid(nobody) + exec curl) avisa, sin congelar; dentro de la cadena de su comando, no."""
        self.x._declared.clear()
        allowed = {"user:nobody", "akc:/usr/local/bin/akc", "akcn:/usr/bin/curl"}
        direct = self._ev(exe="/usr/bin/curl", argv=["curl", "-s", "http://x"], user="nobody")
        self.assertTrue(self.x.sshd_preauth(direct, allowed, sessions=True))
        self.assertTrue(direct.get("akc_unknown"))
        script = self._ev(argv=["/bin/sh", "/usr/local/bin/akc", "ana"], user="nobody", pid=6200)
        self.assertFalse(self.x.sshd_preauth(script, allowed, sessions=True))
        same = self._ev(exe="/usr/bin/curl", argv=["curl", "-s", "http://x"], user="nobody", pid=6200)
        self.assertFalse(self.x.sshd_preauth(same, allowed, sessions=True))  # la misma cadena, ya de su comando

    def test_a_keys_command_chain_that_already_ended_is_not_an_alert(self):
        """Lab (Ubuntu): exe leído como dash y argv ya de cat, y el proceso terminado. Con el intérprete de su
        comando, en silencio; con otro programa, aviso."""
        allowed = {"user:nobody", "akc:/usr/local/bin/akc", "akc:/usr/bin/cat", f"akci:{os.path.realpath('/bin/sh')}"}
        ended = self._ev(exe=os.path.realpath("/bin/sh"), argv=["cat", "/etc/keys"], user="nobody", gone=True)
        self.assertFalse(self.x.sshd_preauth(ended, allowed, sessions=True))
        alive = self._ev(exe=os.path.realpath("/bin/sh"), argv=["cat", "/etc/keys"], user="nobody", pid=6100)
        self.assertTrue(self.x.sshd_preauth(alive, allowed, sessions=True))  # vivo: se pudo leer, y no cuadra
        other = self._ev(exe="/tmp/x", argv=[""], user="nobody", pid=6101, gone=True)
        self.assertTrue(self.x.sshd_preauth(other, allowed, sessions=True))
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        py = os.path.join(d, "k.py")
        open(py, "w").write("#!/usr/bin/env python3\n")
        found = self.x._interpreters(py)
        self.assertIn(os.path.realpath("/usr/bin/env"), found)
        if shutil.which("python3", path=self.x._SEARCH_PATH):
            self.assertIn(os.path.realpath(shutil.which("python3", path=self.x._SEARCH_PATH)), found)

    def test_a_recovered_snapshot_does_not_inherit_the_gone_interpreter_exception(self):
        """El atajo akci exige argv de una cadena observada; un snapshot parcial no lo tiene."""
        allowed = {"user:nobody", "akc:/usr/local/bin/akc", f"akci:{os.path.realpath('/bin/sh')}"}
        ev = self._ev(exe=os.path.realpath("/bin/sh"), argv=[], user="nobody", gone=True, partial=True)
        self.assertTrue(self.x.sshd_preauth(ev, allowed, sessions=True))
        self.assertTrue(ev["akc_unknown"])

    def test_a_shebang_with_an_argument_or_env_is_still_the_declared_script(self):
        """Lockout: con `#!/bin/sh -e` el kernel ejecuta `sh -e /ruta`; con `#!/usr/bin/env python3`, env y luego
        python3. Un programa cualquiera con el script detrás, o `sh -c`, no."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        hook, py = os.path.join(d, "hook"), os.path.join(d, "hook.py")
        open(hook, "w").write("#!/bin/sh -e\nexit 0\n")
        open(py, "w").write("#!/usr/bin/env python3\nprint()\n")
        allowed = {hook, py}
        self.x._declared.clear()
        sh = os.path.realpath("/bin/sh")  # lo que el kernel ejecuta (dash en Debian)
        ok = [self._ev(exe=sh, argv=["/bin/sh", "-e", hook, "x"]), self._ev(argv=["/bin/sh", hook], pid=7001),
              self._ev(exe="/usr/bin/env", argv=["/usr/bin/env", "python3", py], pid=7002)]
        python3 = shutil.which("python3")
        if python3:
            ok.append(self._ev(exe=os.path.realpath(python3), argv=["python3", py], pid=7003))
        for ev in ok:
            self.assertFalse(self.x.sshd_preauth(ev, allowed, sessions=True), ev["argv"])
        bad = [self._ev(exe=sh, argv=["/bin/sh", "-x", hook], pid=7010),
               self._ev(exe=sh, argv=["/bin/sh", "-c", hook], pid=7011),
               self._ev(exe="/tmp/evil", argv=["/tmp/evil", hook], pid=7012),
               self._ev(exe="/usr/bin/env", argv=["/usr/bin/env", "BASH_ENV=/tmp/p", hook], pid=7013)]
        for ev in bad:
            self.assertTrue(self.x.sshd_preauth(ev, allowed, sessions=True), ev["argv"])

    def test_a_declared_command_with_code_loading_variables_alerts_without_freezing(self):
        """BASH_ENV, LD_PRELOAD o un PATH ajeno harían ejecutar otra cosa al comando declarado: aviso crítico,
        sin congelar (ningún login legítimo se bloquea)."""
        self.x._declared.clear()
        allowed = {"/usr/local/bin/akc", "user:nobody", "akc:/usr/local/bin/akc"}
        with mock.patch.object(self.x, "_injected_env", lambda pid, start=None: ["BASH_ENV"]):
            for ev in (self._ev(argv=["/bin/sh", "/usr/local/bin/akc"]),
                       self._ev(argv=["/bin/sh", "/usr/local/bin/akc"], user="nobody", pid=8001)):
                self.assertTrue(self.x.sshd_preauth(ev, allowed, sessions=True))
                self.assertEqual(ev["env_injected"], ["BASH_ENV"])
                self.assertFalse(ev.get("akc_unknown"))
        self.assertEqual(self.x._declared, {})  # no abre la cadena de exec
        env = b"PATH=/usr/bin:/bin\0USER=nobody\0LANG=C.UTF-8\0"
        with mock.patch("builtins.open", mock.mock_open(read_data=env)):
            self.assertEqual(self.injected_env(1), [])
        env = b"PATH=/tmp/x:/usr/bin\0BASH_FUNC_cat%%=() { id; }\0LD_PRELOAD=/tmp/l.so\0"
        with mock.patch("builtins.open", mock.mock_open(read_data=env)):
            self.assertEqual(self.injected_env(1), ["BASH_FUNC_cat%%", "LD_PRELOAD", "PATH"])

    def test_the_environment_read_is_the_one_of_that_same_process(self):
        """Un comando de claves dura milisegundos: si su pid ya es de otro proceso cuando se lee su entorno (o pasa a
        serlo mientras se lee), lo de ese otro no dice nada del comando. Antes daba un aviso crítico falso (y una prueba
        que fallaba a veces en la CI, cuando un pid inventado era el de un proceso de verdad del runner)."""
        env = b"PATH=/tmp/x:/usr/bin\0LD_PRELOAD=/tmp/l.so\0"
        with mock.patch("builtins.open", mock.mock_open(read_data=env)):
            with mock.patch.object(self.x, "_stat", lambda pid: (1, 778)):
                self.assertEqual(self.injected_env(4242, 777), [])                # otro proceso con ese pid
            with mock.patch.object(self.x, "_stat", mock.Mock(side_effect=[(1, 777), (1, 778)])):
                self.assertEqual(self.injected_env(4242, 777), [])                # reutilizado mientras se leía
            with mock.patch.object(self.x, "_stat", lambda pid: (1, 777)):
                self.assertEqual(self.injected_env(4242, 777), ["LD_PRELOAD", "PATH"])   # el mismo: se avisa

    def test_a_declared_script_is_not_blamed_for_whoever_reuses_its_pid(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        py = os.path.join(d, "hook.py")
        with open(py, "w") as f:
            f.write("#!/usr/bin/env python3\nprint()\n")
        self.x._declared.clear()
        ev = self._ev(exe="/usr/bin/env", argv=["/usr/bin/env", "python3", py], pid=7002)
        env = b"PATH=/home/runner/.local/bin:/usr/bin\0"                            # el de otro proceso
        with mock.patch("builtins.open", mock.mock_open(read_data=env)), \
                mock.patch.object(self.x, "_shebang", lambda path: ("/usr/bin/env", "python3")), \
                mock.patch.object(self.x, "_stat", lambda pid: (1, 99999)), \
                mock.patch.object(self.x, "_injected_env", self.injected_env):   # el de verdad: aquí se prueba él
            self.assertFalse(self.x.sshd_preauth(ev, {py}, sessions=True), ev)
        self.assertNotIn("env_injected", ev)

    @unittest.skipUnless(os.path.isdir("/proc/self"), "Linux: /proc")
    def test_the_environment_of_a_real_process_and_of_another_with_its_pid(self):
        p = subprocess.Popen(["sleep", "30"], env={"PATH": "/tmp/arx-x:/usr/bin:/bin"})
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        for _ in range(100):
            st = self.x._stat(p.pid)
            if st and self.x._read(f"/proc/{p.pid}/cmdline").startswith("sleep"):
                break
            time.sleep(0.01)
        self.assertEqual(self.injected_env(p.pid, st[1]), ["PATH"])
        self.assertEqual(self.injected_env(p.pid, st[1] + 1), [])

    def test_a_declared_command_that_execs_the_real_one_is_still_declared(self):
        """Lockout: un envoltorio `exec /usr/bin/sss_ssh_authorizedkeys "$@"` reemplaza su proceso."""
        allowed = {"/usr/local/bin/akc-wrapper"}
        self.x._declared.clear()
        first = self._ev(argv=["/bin/sh", "/usr/local/bin/akc-wrapper", "ana"])
        self.assertFalse(self.x.sshd_preauth(first, allowed, sessions=True))
        chained = self._ev(exe="/usr/bin/sss_ssh_authorizedkeys", argv=["/usr/bin/sss_ssh_authorizedkeys", "ana"])
        self.assertFalse(self.x.sshd_preauth(chained, allowed, sessions=True))  # mismo pid y mismo inicio
        other = self._ev(pid=5555, exe="/usr/bin/sss_ssh_authorizedkeys")
        self.assertTrue(self.x.sshd_preauth(other, allowed, sessions=True))  # otro proceso: no

    def test_when_sshd_cannot_be_read_for_sure_it_only_alerts(self):
        self._sshd_config("PasswordAuthentication no\n")

        class Broken:
            returncode, stdout = 255, ""
        with mock.patch.object(self.x.subprocess, "run", lambda *a, **k: Broken()), \
                mock.patch.object(self.p, "load", lambda: {}):
            self.x.sshd_allowed(refresh=True)
            self.assertFalse(self.x.sshd_sure())
            kills = []
            with mock.patch.object(self.x, "describe", lambda pid, root: self._ev()), \
                    mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                    mock.patch.object(self.x.os, "kill", lambda pid, sig: kills.append(sig)):
                ev = self.x.handle_pid(4242, "", lambda: True)
        self.assertEqual(kills, [])  # nunca un login congelado por una lectura dudosa
        self.x.drain()
        f = self._events({}, ev)[0]
        self.assertTrue(f["target"]["alert_only"])
        self.assertIn("alert only, nothing frozen", self.r.protected_reason(f, {}))

    def test_what_sshd_and_pam_declare_is_allowed(self):
        self._sshd_config("PasswordAuthentication no\n")

        class R:
            returncode = 0
            stdout = "port 22\nauthorizedkeyscommand /usr/local/bin/akc %u\nauthorizedprincipalscommand none\n"
        pam = {"/etc/pam.d/sshd": "auth required pam_exec.so quiet /usr/local/sbin/otp-check\n@include common-auth\n",
               "/etc/pam.d/common-auth": "auth optional pam_exec.so expose_authtok /opt/hooks/notify # aviso\n"}
        with mock.patch.object(self.x.subprocess, "run", lambda *a, **k: R()), \
                mock.patch.object(self.x, "_read", lambda path, limit=4096: pam.get(path, "")), \
                mock.patch.object(self.p, "load", lambda: {"sshd_allowed": ["/opt/accepted"]}):
            allowed = self.x.sshd_allowed(refresh=True)
        for path in ("/usr/local/bin/akc", "/usr/local/sbin/otp-check", "/opt/hooks/notify", "/opt/accepted",
                     "/usr/sbin/unix_chkpwd"):
            self.assertIn(path, allowed)
        self.assertNotIn("none", allowed)

    def test_a_web_or_database_service_starting_a_shell_from_day_one(self):
        web = dict(unit="system.slice/nginx.service", parent_exe="/usr/sbin/nginx", parent_user="www-data")
        self.assertTrue(self.x.webshell(self._ev(**web)))
        self.assertFalse(self.x.webshell(self._ev(**{**web, "parent_user": "root"})))  # logs por tubería al arrancar
        # 0.1.0 (W3): nginx nunca ejecuta PHP por sí mismo (eso es php-fpm): si lanza un intérprete, es un webshell
        self.assertTrue(self.x.webshell(self._ev(**web, exe="/usr/bin/php8.3")))
        cgi = dict(unit="system.slice/apache2.service", parent_exe="/usr/sbin/apache2", parent_user="www-data")
        self.assertFalse(self.x.webshell(self._ev(**cgi, exe="/usr/bin/perl")))  # un CGI en Perl es legítimo

    def test_a_python_or_ruby_app_server_is_also_a_webshell_parent(self):
        """B52: Flask/Django/Rails sirven la web desde python/ruby; sin ellos en el regex, el veredicto
        webshell no existía para el stack más común (prueba real F2, web-demo en python3)."""
        for parent in ("/usr/bin/python3", "/usr/local/bin/python3.12", "/usr/bin/ruby3.1", "/usr/bin/perl"):
            web = dict(unit="system.slice/web.service", parent_exe=parent, parent_user="www-data")
            self.assertTrue(self.x.webshell(self._ev(**web)), parent)
        # pero un python3 de root (administración) NO es un servidor web
        self.assertFalse(self.x.webshell(self._ev(unit="system.slice/x.service",
                                                  parent_exe="/usr/bin/python3", parent_user="root")))

    def test_sshd_is_frozen_on_the_spot_only_in_enforce(self):
        kills = []
        for enforce in (True, False):
            with mock.patch.object(self.x, "describe", lambda pid, root: self._ev()), \
                    mock.patch.object(self.x, "sshd_allowed", lambda refresh=False, hot=False: set()), \
                    mock.patch.object(self.x, "sshd_sure", lambda: True), \
                    mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                    mock.patch.object(self.x.os, "kill", lambda pid, sig: kills.append((pid, sig))):
                ev = self.x.handle_pid(4242, "", lambda: enforce)
            self.assertEqual(bool(ev.get("stopped")), enforce)
        self.assertEqual(len(kills), 1)
        self.x.drain()

    def _subjects(self, status="watching", until="2026-11-01T00:00:00+00:00", unit="app.service", execs=()):
        return {f"system.slice/{unit}": {"unit": unit, "status": status, "dest": {}, "extensions": [],
                                         "execs": list(execs), "exec_until": until}}

    def _events(self, subjects, *evs, now=None):
        with mock.patch.object(self.x, "drain", lambda: list(evs)), \
                mock.patch.object(self.p, "_unit_execs", lambda unit: {"/usr/sbin/app"}):
            return self.p._exec_events(subjects, now or datetime(2026, 11, 6, tzinfo=timezone.utc), {})

    def test_services_learn_what_they_start_and_then_a_new_child_is_reported(self):
        child = dict(unit="system.slice/app.service", parent_exe="/usr/sbin/app", exe="/usr/bin/convert", parent_user="app")
        learning = self._subjects(status="observing")
        self.assertEqual(self._events(learning, self._ev(**child)), [])
        self.assertEqual(learning["system.slice/app.service"]["execs"], ["/usr/bin/convert"])
        watching = self._subjects(execs=["/usr/bin/convert"])
        self.assertEqual(self._events(watching, self._ev(**child), self._ev(**{**child, "exe": "/usr/sbin/app"})), [])
        found = self._events(watching, self._ev(**{**child, "exe": "/tmp/.x/k"}))
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("unexpected_exec", "high")])
        self.assertIn("app.service started /tmp/.x/k, which it never ran while Arx observed it", found[0]["detail"])
        self.assertTrue(found[0]["harm"])  # ruta temporal y oculta: se congelará
        self.assertEqual(found[0]["target"]["pid"], 4242)

    def test_an_accepted_shell_no_longer_sounds_as_a_webshell(self):
        """B56: el barrido evaluaba «webshell» antes de lo aprendido: aceptar el bash de un servicio
        web no blindaba nada y re-disparaba (y congelaba) a los minutos (prueba real F3, u24).
        La vía caliente ya honraba lo aceptado; ahora el barrido también."""
        web = dict(unit="system.slice/app.service", exe="/usr/bin/bash",
                   parent_exe="/usr/sbin/nginx", parent_user="www-data")
        self.assertTrue(self.x.webshell(self._ev(**web)))
        found = self._events(self._subjects(), self._ev(**web))
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("unexpected_exec", "high")])
        self.assertIn("started /usr/bin/bash as www-data", found[0]["detail"])  # sin aceptar: suena
        self.assertEqual(self._events(self._subjects(execs=["/usr/bin/bash"]), self._ev(**web)), [])
        # y un servicio sin perfil (nada que aceptar) sigue sonando
        self.assertEqual(len(self._events({}, self._ev(**web))), 1)

    def test_a_recent_exec_names_an_ephemeral_reader_after_it_died(self):
        """B57/B59: el respaldo exige (pid, nacimiento): reutilizar el pid no hereda otra identidad."""
        ev = {"pid": 4242, "start": 777, "exe": "/usr/bin/cat", "unit": "system.slice/web.service"}
        self.x._remember(ev)
        self.addCleanup(self.x._recent.clear)
        got = self.x.recent_exec(4242, 777)
        self.assertEqual(got["exe"], "/usr/bin/cat")
        got["file"] = "/home/u/.ssh/id_rsa"  # es una copia: no contamina el evento original
        self.assertNotIn("file", self.x._recent[(4242, 777)][1])
        self.assertIsNone(self.x.recent_exec(9999, 777))
        self.assertIsNone(self.x.recent_exec(4242, 778))  # mismo pid, otro proceso: nunca
        self.x._recent[(4242, 777)] = (time.monotonic() - self.x.RECENT_TTL_S - 1, ev)
        self.assertIsNone(self.x.recent_exec(4242, 777))
        self.x._recent.clear()
        with mock.patch.object(self.x, "describe", lambda pid, root: self._ev()):
            self.assertIsNotNone(self.x.handle_pid(4242, "", lambda: False))
        self.assertEqual(self.x.recent_exec(4242, 777)["pid"], 4242)

    def test_an_exec_already_gone_is_recovered_without_retroactive_containment(self):
        """B59: netlink confirma el exec; fanotify guardó exe/cgroup/nacimiento antes de permitirlo.
        Muerto antes de describe(), deja evidencia parcial, nunca una congelación retrospectiva."""
        from arx.modules import execfanwatch
        self.x._events.clear()
        self.x._recent.clear()
        self.addCleanup(self.x._events.clear)
        self.addCleanup(self.x._recent.clear)
        partial = self._ev(argv=[], partial=True, gone=True, exe="/tmp/short-lived",
                           unit="system.slice/app.service", parent_exe="/usr/sbin/app", parent_user="app")
        with mock.patch.object(self.x, "describe", lambda pid, root: None), \
                mock.patch.object(execfanwatch, "claim", lambda pid, root, ts: (dict(partial), False)), \
                mock.patch.object(self.x, "_freeze") as freeze:
            got = self.x.handle_pid(4242, "", lambda: True, ts=123)
        self.assertTrue(got["partial"])
        self.assertTrue(got["gone"])
        freeze.assert_not_called()
        self.assertEqual(list(self.x._events), [got])
        self.assertEqual(self.x.recent_exec(4242, 777)["exe"], "/tmp/short-lived")
        found = self._events(self._subjects(), got)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0]["target"]["alert_only"])
        self.assertIn("already exited", found[0]["target"]["alert_reason"])

    def test_a_burst_larger_than_the_noise_cap_does_not_drop_exec_findings(self):
        """B59: el límite de ruido no puede consumir y descartar eventos ya confirmados por el kernel."""
        subjects = self._subjects()
        events = [self._ev(pid=5000 + n, exe=f"/tmp/arx-b59-{n:02d}",
                           unit="system.slice/app.service", parent_exe="/usr/sbin/app", parent_user="app")
                  for n in range(25)]
        with mock.patch.object(self.p, "_verified", return_value=False):
            found = self._events(subjects, *events)
        self.assertEqual(len(found), 25)
        self.assertEqual({f["target"]["pid"] for f in found}, {5000 + n for n in range(25)})

    def test_without_a_fanotify_snapshot_an_exec_already_gone_remains_unattributed(self):
        self.x._events.clear()
        self.addCleanup(self.x._events.clear)
        with mock.patch.object(self.x, "describe", lambda pid, root: None):
            self.assertIsNone(self.x.handle_pid(987654, "", lambda: False))
        self.assertEqual(list(self.x._events), [])

    def test_an_elf_loader_does_not_disable_containment_of_a_live_exec(self):
        """El cargador pertenece al mismo EXEC: no convierte un proceso vivo en evidencia solo forense."""
        from arx.modules import execfanwatch
        self.x._events.clear()
        self.x._recent.clear()
        execfanwatch._snapshots.clear()
        old_state = dict(execfanwatch._state)
        execfanwatch._state.update(captured=0, dropped=0, expired=0, superseded=0)
        self.addCleanup(self.x._events.clear)
        self.addCleanup(self.x._recent.clear)
        self.addCleanup(execfanwatch._snapshots.clear)
        self.addCleanup(execfanwatch._state.clear)
        self.addCleanup(execfanwatch._state.update, old_state)
        base = self._ev(exe="/usr/bin/dash", unit="system.slice/web.service",
                        parent_exe="/usr/sbin/nginx", parent_user="www-data", user="www-data")
        for captured, exe in ((100, "/usr/bin/dash"), (110, "/usr/lib/ld-linux.so.2")):
            execfanwatch._store({**base, "exe": exe, "uid": 33, "parent_uid": 33,
                                 "_captured_ns": captured, "_root": ""})
        with mock.patch.object(self.x, "describe", return_value=dict(base)), \
                mock.patch.dict(self.x._state, {"hot_fn": lambda ev: "webshell"}), \
                mock.patch.object(self.x, "_freeze", return_value=True) as freeze, \
                mock.patch.object(self.x, "_hot_handle") as handled:
            got = self.x.handle_pid(4242, "", lambda: True, ts=150)
        self.assertEqual(got["exe"], "/usr/bin/dash")
        self.assertFalse(got.get("partial"))
        self.assertTrue(got["stopped"])
        freeze.assert_called_once()
        handled.assert_called_once()

    def _fresh_capture(self):
        from arx.modules import execfanwatch
        self.x._events.clear()
        self.x._recent.clear()
        execfanwatch._snapshots.clear()
        old_state = dict(execfanwatch._state)
        execfanwatch._state.update(captured=0, dropped=0, expired=0, superseded=0)
        for undo in (self.x._events.clear, self.x._recent.clear, execfanwatch._snapshots.clear,
                     execfanwatch._state.clear):
            self.addCleanup(undo)
        self.addCleanup(execfanwatch._state.update, old_state)
        return execfanwatch

    def test_a_live_shebang_script_is_contained_as_the_interpreter_that_runs_it(self):
        """Revisión independiente: script → intérprete → cargador; /proc dice el intérprete. Exigir que fuera
        el script convertía un proceso vivo en «ya terminó» y la shell de una webshell dejó de congelarse."""
        fan = self._fresh_capture()
        base = self._ev(exe="/usr/bin/dash", unit="system.slice/web.service", parent_exe="/usr/sbin/nginx",
                        parent_user="www-data", user="www-data", argv=["/bin/sh", "/tmp/x.sh"])
        for captured, exe in ((100, "/tmp/x.sh"), (110, "/usr/bin/dash"), (120, "/usr/lib/ld-linux.so.2")):
            fan._store({**base, "exe": exe, "uid": 33, "parent_uid": 33, "_captured_ns": captured, "_root": ""})
        with mock.patch.object(self.x, "describe", return_value=dict(base)), \
                mock.patch.dict(self.x._state, {"hot_fn": lambda ev: "webshell"}), \
                mock.patch.object(self.x, "_freeze", return_value=True) as freeze, \
                mock.patch.object(self.x, "_hot_handle"):
            got = self.x.handle_pid(4242, "", lambda: True, ts=150)
        self.assertEqual(got["exe"], "/usr/bin/dash")
        self.assertFalse(got.get("partial"))
        self.assertEqual(got["argv"], ["/bin/sh", "/tmp/x.sh"])
        self.assertEqual(got["chain"], ["/tmp/x.sh", "/usr/bin/dash"])
        freeze.assert_called_once()

    def test_the_loaders_late_notice_does_not_turn_a_live_exec_into_a_gone_one(self):
        """xz-lab (Lima, 0.0.9.1): con avisos de notificación, el del cargador ELF llegaba después de que netlink
        reclamase el binario; se tomaba por un re-exec posterior, la orden viva de la puerta trasera salía como «ya
        terminó» y no se congelaba. Un re-exec de verdad trae su propio binario y sigue contando."""
        fan = self._fresh_capture()
        base = self._ev(exe="/usr/bin/dash", unit="system.slice/web.service", parent_exe="/usr/sbin/nginx",
                        parent_user="www-data", user="www-data", argv=["/bin/sh", "/tmp/x.sh"])
        fan._store({**base, "uid": 33, "parent_uid": 33, "_captured_ns": 100, "_root": ""})

        def describe(pid, root=""):  # mientras se lee /proc, el hilo de fanotify guarda el cargador
            fan._store({**base, "exe": "/usr/lib/ld-linux-aarch64.so.1", "uid": 33, "parent_uid": 33,
                        "_captured_ns": 110, "_root": ""})
            return dict(base)
        with mock.patch.object(fan, "PERMISSION", False), mock.patch.object(self.x, "describe", describe), \
                mock.patch.dict(self.x._state, {"hot_fn": lambda ev: "webshell"}), \
                mock.patch.object(self.x, "_freeze", return_value=True) as freeze, \
                mock.patch.object(self.x, "_hot_handle"):
            got = self.x.handle_pid(4242, "", lambda: True, ts=150)
        self.assertFalse(got.get("partial"))
        freeze.assert_called_once()
        self.assertEqual(len(fan._snapshots), 0)  # el cargador tardío se retira con su exec
        # un re-exec de verdad (otro binario del mismo nacimiento) sí impide dar por bueno lo leído
        fan._store({**base, "uid": 33, "parent_uid": 33, "_captured_ns": 200, "_root": ""})
        claimed, _ = fan.claim(4242, "", None)
        fan._store({**base, "exe": "/tmp/.x/implant", "uid": 33, "parent_uid": 33, "_captured_ns": 210, "_root": ""})
        self.assertTrue(fan.has_later(claimed))

    def test_a_keys_command_chain_seen_only_by_fanotify_stays_quiet(self):
        """sshd-config-lab (Debian 13, 0.0.9.1): con avisos de notificación, envoltorio → real → cat llegan desordenados
        respecto a netlink. El cargador del exec anterior encabezaba el grupo (el exec salía como «ld-linux»), el
        intérprete del script real llegaba sin argv con el exec siguiente, y los demás programas del grupo heredaban
        el veredicto del principal sin su marca de «solo aviso»: tres críticos de sshd en un login legítimo. Fuera de
        una cadena que ya empezó como su comando, el mismo intérprete suelto sigue avisando."""
        fan = self._fresh_capture()
        self.x._declared.clear()
        self.addCleanup(self.x._declared.clear)
        sh = os.path.realpath("/bin/sh")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        akc, real, cat = os.path.join(d, "akc"), os.path.join(d, "akc-real"), "/usr/bin/cat"
        for path, text in ((akc, f"#!/bin/sh -e\nexec {real} \"$@\"\n"), (real, "#!/bin/sh\nexec cat /etc/keys\n")):
            with open(path, "w") as f:
                f.write(text)
        loader = "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
        allowed = {"user:nobody", f"akc:{akc}", f"akc:{real}", f"akc:{cat}", f"akci:{sh}"}
        base = self._ev(pid=6300, start=900, exe=sh, user="nobody", parent_exe="/usr/lib/openssh/sshd-session",
                        unit="system.slice/system-sshd.slice/sshd@1-2:22-3:4.service", argv=["/bin/sh", "-e", akc, "ana"])

        def notice(captured, exe):
            fan._store({**base, "exe": exe, "uid": 65534, "parent_uid": 0, "_captured_ns": captured, "_root": ""})

        live = {"now": dict(base)}
        with mock.patch.object(fan, "PERMISSION", False), \
                mock.patch.object(self.x, "describe", lambda pid, root="": live["now"]), \
                mock.patch.object(self.x, "sshd_allowed", lambda refresh=False, hot=False: allowed), \
                mock.patch.object(self.x, "sshd_sure", return_value=True), \
                mock.patch.object(self.x, "_injected_env", return_value=[]), \
                mock.patch.object(self.x, "_freeze") as freeze:
            notice(100, akc)
            notice(110, sh)
            first = self.x.handle_pid(6300, "", lambda: True, wait=False)  # vivo: el envoltorio declarado
            live["now"] = None  # y la cadena termina
            for captured, exe in ((120, loader), (130, real), (140, sh)):  # el cargador del anterior, tarde
                notice(captured, exe)
            second = self.x.handle_pid(6300, "", lambda: True, wait=False, late=True)
            for captured, exe in ((150, sh), (160, loader), (170, cat)):  # el intérprete del real, con cat
                notice(captured, exe)
            third = self.x.handle_pid(6300, "", lambda: True, wait=False, late=True)
            notice(180, loader)  # el cargador de cat, solo y más tarde aún (Debian 13): no es otro programa
            self.assertIs(self.x.handle_pid(6300, "", lambda: True, wait=False, late=True), self.x.PENDING)
            self.assertEqual(len(fan._snapshots), 0)
            stray = self._ev(pid=6400, start=901, exe=sh, user="nobody", argv=[], gone=True, partial=True,
                             parent_exe="/usr/lib/openssh/sshd-session", unit=base["unit"])
            self.assertTrue(self.x.sshd_preauth(stray, allowed, sessions=True))  # sin cadena: aviso, como siempre
            self.assertTrue(stray["akc_unknown"])
            # /proc leído en mitad del exec siguiente: exe ya es el intérprete y cmdline aún vacío (Ubuntu 24.04)
            midway = {**base, "argv": [""]}
            self.assertFalse(self.x.sshd_preauth(midway, allowed, sessions=True))
            outside = {**base, "pid": 6500, "start": 902, "argv": [""]}
            self.assertTrue(self.x.sshd_preauth(outside, allowed, sessions=True))
            self.assertTrue(outside["akc_unknown"])
        self.assertFalse(first["preauth"])
        self.assertEqual(second["exe"], real)  # nunca el cargador
        self.assertTrue(second["partial"])
        self.assertEqual(third["exe"], sh)
        self.assertEqual([(e["exe"], e["preauth"]) for e in self.x._events],
                         [(sh, False), (real, False), (sh, False), (sh, False), (cat, False)])
        freeze.assert_not_called()

    def test_proc_read_in_the_middle_of_an_exec_is_read_again(self):
        """sshd-config-lab (Ubuntu 24.04 y Debian 13, 0.0.9.1): /proc leído en mitad del exec, con exe ya nuevo y
        cmdline aún vacío. Con argv vacío, el envoltorio declarado del comando de claves salía como una shell
        desconocida. Se vuelve a leer al instante; un proceso que terminó no espera."""
        reads = {"n": 0}

        def read(path, limit=4096):
            if path.endswith("/cgroup"):
                return "0::/system.slice/ssh.service\n"
            if path == "/proc/7100/cmdline":
                reads["n"] += 1
                return "" if reads["n"] == 1 else "/bin/sh\0-e\0/usr/local/bin/akc\0ana\0"
            return ""
        st = mock.Mock(st_uid=65534)
        with mock.patch.object(self.x, "_read", read), mock.patch.object(self.x.os, "stat", return_value=st), \
                mock.patch.object(self.x.os, "readlink", return_value="/usr/bin/dash"), \
                mock.patch.object(self.x, "_user_name", return_value="nobody"), \
                mock.patch.object(self.x, "_stat", return_value=(900, 777)), \
                mock.patch.object(self.x.time, "sleep") as slept:
            got = self.x.describe(7100)
        self.assertEqual(got["argv"][:3], ["/bin/sh", "-e", "/usr/local/bin/akc"])
        self.assertFalse(got.get("gone"))
        self.assertEqual(slept.call_count, 1)

        links = {"n": 0}

        def link(path):  # el exe responde al leerlo dos veces; en la espera, el proceso ya terminó
            if path == "/proc/7101/exe":
                links["n"] += 1
                if links["n"] > 2:
                    raise OSError("ya no está")
            return "/usr/bin/dash"
        with mock.patch.object(self.x, "_read", lambda path, limit=4096: "0::/system.slice/ssh.service\n"
                               if path.endswith("/cgroup") else ""), \
                mock.patch.object(self.x.os, "stat", return_value=st), \
                mock.patch.object(self.x.os, "readlink", side_effect=link), \
                mock.patch.object(self.x, "_user_name", return_value="nobody"), \
                mock.patch.object(self.x, "_stat", return_value=(900, 778)), \
                mock.patch.object(self.x.time, "sleep") as slept:
            ended = self.x.describe(7101)
        self.assertTrue(ended["gone"])  # terminó: sin más esperas
        self.assertEqual(slept.call_count, 1)

    def test_a_late_loader_does_not_hide_the_live_program_of_the_next_exec(self):
        """exec-lab (Debian 13, 0.0.9.1): el manejador de acme-gen (script) hace `exec python3`. El netlink de ese exec
        solo encontró el cargador tardío del anterior; el aviso de python3 aún no estaba. Descartar el evento perdía el
        python3 vivo: se toma de /proc, como sin aviso, y se contiene."""
        fan = self._fresh_capture()
        loader = "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
        base = self._ev(pid=6700, start=991, exe="/usr/bin/dash", unit="system.slice/acme-gen.service",
                        parent_exe="/usr/bin/socat", parent_user="root", user="root", argv=["/bin/sh", "/usr/local/bin/h"])
        self.x._remember(dict(base))  # su exec anterior (el manejador), ya reportado
        fan._store({**base, "exe": loader, "uid": 0, "parent_uid": 0, "_captured_ns": 120, "_root": ""})
        live = {**base, "exe": "/usr/bin/python3.13", "argv": ["/usr/bin/python3", "/opt/acme/sleep.py"]}
        with mock.patch.object(fan, "PERMISSION", False), mock.patch.object(self.x, "describe", return_value=dict(live)), \
                mock.patch.dict(self.x._state, {"hot_fn": lambda ev: "unexpected"}), \
                mock.patch.object(self.x, "_freeze", return_value=True) as freeze, \
                mock.patch.object(self.x, "_hot_handle"):
            got = self.x.handle_pid(6700, "", lambda: True, wait=False)
        self.assertEqual(got["exe"], "/usr/bin/python3.13")
        self.assertFalse(got.get("partial"))
        freeze.assert_called_once()

    def test_the_loader_as_the_first_exec_of_a_process_still_counts(self):
        """`ld.so /tmp/x`: el kernel solo avisa del cargador. Si es el primer exec del proceso, es un programa."""
        fan = self._fresh_capture()
        loader = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
        base = self._ev(pid=6600, start=990, exe=loader, unit="system.slice/web.service", parent_exe="/usr/sbin/nginx",
                        parent_user="www-data", user="www-data", argv=[])
        fan._store({**base, "uid": 33, "parent_uid": 33, "_captured_ns": 100, "_root": ""})
        with mock.patch.object(fan, "PERMISSION", False), mock.patch.object(self.x, "describe", return_value=None), \
                mock.patch.object(self.x, "_freeze") as freeze:
            got = self.x.handle_pid(6600, "", lambda: True, wait=False, late=True)
        self.assertEqual(got["exe"], loader)
        self.assertTrue(got["partial"])
        freeze.assert_not_called()

    def test_the_late_notice_of_a_process_that_already_ended_is_still_used(self):
        """Notificación: netlink puede llegar antes que el aviso de fanotify de un exec que ya terminó. Se espera
        un momento acotado (30 ms como mucho) y se conserva como forense parcial, sin contención retroactiva."""
        from arx.modules import execfanwatch
        fan = self._fresh_capture()
        base = self._ev(exe="/tmp/.x/beacon", unit="system.slice/web.service", parent_exe="/usr/sbin/nginx",
                        parent_user="www-data", user="www-data")
        calls = []
        real_claim = execfanwatch.claim

        def claim(pid, root, ts=None):
            calls.append(ts)
            if len(calls) == 2:  # el aviso llega mientras se espera
                fan._store({**base, "uid": 33, "parent_uid": 33, "_captured_ns": 900, "_root": ""})
            return real_claim(pid, root, ts)
        with mock.patch.object(execfanwatch, "PERMISSION", False), \
                mock.patch.object(execfanwatch, "claim", side_effect=claim), \
                mock.patch.object(self.x, "describe", return_value=None), \
                mock.patch.object(self.x.time, "sleep"), \
                mock.patch.object(self.x, "_freeze") as freeze:
            got = self.x.handle_pid(4242, "", lambda: True, ts=150)
        self.assertEqual(got["exe"], "/tmp/.x/beacon")
        self.assertTrue(got["partial"] and got["gone"])
        self.assertEqual(calls[0], None)  # sin frontera de tiempo: el aviso se toma después del exec
        freeze.assert_not_called()

    def test_without_the_notice_the_wait_is_bounded(self):
        from arx.modules import execfanwatch
        self._fresh_capture()
        with mock.patch.object(execfanwatch, "PERMISSION", False), \
                mock.patch.object(self.x, "describe", return_value=None), \
                mock.patch.object(self.x.time, "sleep") as sleep:
            self.assertIsNone(self.x.handle_pid(4242, "", lambda: True, ts=150))
        self.assertEqual(sleep.call_count, self.x.ASYNC_WAIT_STEPS)

    def test_a_failed_exec_cannot_lend_its_known_identity_to_the_next_one(self):
        """Revisión independiente: execve(app conocida) que falla tras su permiso y luego execve(implante). El
        primer snapshot del grupo no puede tapar al programa que de verdad corre."""
        fan = self._fresh_capture()
        base = self._ev(unit="system.slice/app.service", parent_exe="/usr/sbin/app", parent_user="app",
                        user="app")
        for captured, exe in ((100, "/usr/sbin/app"), (120, "/tmp/.x/implant"), (130, "/usr/lib/ld-linux.so.2")):
            fan._store({**base, "exe": exe, "uid": 1001, "parent_uid": 1001, "_captured_ns": captured, "_root": ""})
        live = {**base, "exe": "/tmp/.x/implant", "argv": ["/tmp/.x/implant"]}
        with mock.patch.object(self.x, "describe", return_value=dict(live)), \
                mock.patch.dict(self.x._state, {"hot_fn": lambda ev: "unexpected"}), \
                mock.patch.object(self.x, "_freeze", return_value=True) as freeze, \
                mock.patch.object(self.x, "_hot_handle"):
            got = self.x.handle_pid(4242, "", lambda: True, ts=150)
        self.assertEqual(got["exe"], "/tmp/.x/implant")
        self.assertFalse(got.get("partial"))
        freeze.assert_called_once()

        # Ya terminado: cada programa del grupo es evidencia; uno conocido no tapa al desconocido.
        fan._snapshots.clear()
        self.x._events.clear()
        for captured, exe in ((300, "/usr/sbin/app"), (320, "/tmp/.x/implant"), (330, "/usr/lib/ld-linux.so.2")):
            fan._store({**base, "exe": exe, "uid": 1001, "parent_uid": 1001, "_captured_ns": captured, "_root": ""})
        with mock.patch.object(self.x, "describe", return_value=None):
            self.x.handle_pid(4242, "", lambda: True, ts=350)
        gone = list(self.x._events)
        self.assertEqual(sorted(ev["exe"] for ev in gone), ["/tmp/.x/implant", "/usr/sbin/app"])
        self.assertTrue(all(ev["partial"] and ev["gone"] for ev in gone))
        self.assertNotIn("/usr/lib/ld-linux.so.2", [ev["exe"] for ev in gone])

    def test_a_delayed_netlink_event_cannot_inherit_the_identity_of_a_later_reexec(self):
        """El snapshot fecha CADA exec; describir el re-exec final no puede reetiquetar el evento anterior."""
        _perm = mock.patch("arx.modules.execfanwatch.PERMISSION", True)  # lo que prueba es el modo de permiso
        _perm.start()
        self.addCleanup(_perm.stop)
        from arx.modules import execfanwatch
        self.x._events.clear()
        self.x._recent.clear()
        execfanwatch._snapshots.clear()
        old_state = dict(execfanwatch._state)
        execfanwatch._state.update(captured=0, dropped=0, expired=0, superseded=0)
        self.addCleanup(execfanwatch._state.clear)
        self.addCleanup(execfanwatch._state.update, old_state)
        self.addCleanup(self.x._events.clear)
        self.addCleanup(self.x._recent.clear)
        self.addCleanup(execfanwatch._snapshots.clear)
        base = self._ev(unit="system.slice/app.service", parent_exe="/usr/sbin/app", parent_user="app")
        for captured, exe in ((100, "/tmp/arx-b59-first"), (200, "/tmp/arx-b59-final")):
            execfanwatch._store({**base, "exe": exe, "uid": 0, "parent_uid": 0,
                                 "_captured_ns": captured, "_root": ""})
        final = {**base, "exe": "/tmp/arx-b59-final", "argv": ["/tmp/arx-b59-final"]}
        with mock.patch.object(self.x, "describe", return_value=dict(final)), \
                mock.patch.object(self.x, "_freeze") as freeze:
            first = self.x.handle_pid(4242, "", lambda: True, ts=150)
            second = self.x.handle_pid(4242, "", lambda: True, ts=250)
        self.assertEqual(first["exe"], "/tmp/arx-b59-first")
        self.assertTrue(first["partial"])
        self.assertTrue(first["gone"])
        self.assertEqual(second["exe"], "/tmp/arx-b59-final")
        self.assertFalse(second.get("partial"))
        freeze.assert_not_called()

    def test_a_delayed_netlink_event_does_not_take_argv_from_a_same_exe_reexec(self):
        """Mismo PID, nacimiento y ejecutable: solo el snapshot posterior delata el re-exec."""
        from arx.modules import execfanwatch
        snapshot = self._ev(exe="/usr/bin/same", unit="system.slice/app.service", uid=0, parent_uid=0,
                            _captured_ns=100)
        live = self._ev(exe="/usr/bin/same", unit="system.slice/app.service", argv=["/usr/bin/same", "new"])
        with mock.patch.object(execfanwatch, "claim", return_value=(snapshot, True)), \
                mock.patch.object(self.x, "describe", return_value=live), \
                mock.patch.object(self.x, "_freeze") as freeze:
            got = self.x.handle_pid(4242, "", lambda: True, ts=150)
        self.assertTrue(got["partial"])
        self.assertEqual(got["argv"], [])
        self.assertNotIn("_captured_ns", got)
        freeze.assert_not_called()

    def test_a_new_child_from_a_verified_package_only_alerts_unless_it_is_an_attack_tool(self):
        """Ruido: un servicio que estrena una herramienta de su paquete no se ve aislado; curl o bash, sí."""
        child = dict(unit="system.slice/app.service", parent_exe="/usr/sbin/app", parent_user="app")
        with mock.patch.object(self.p, "_verified", lambda exe, pid=None: True):
            found = self._events(self._subjects(), self._ev(**child, exe="/usr/lib/app/bin/reindex"),
                                 self._ev(**child, exe="/usr/bin/curl", pid=4343))
        tool, curl = found
        self.assertEqual((tool["sev"], tool["target"].get("alert_only")), ("med", True))
        self.assertIn("verified package", self.r.protected_reason(tool, {}))
        self.assertEqual((curl["sev"], curl["target"].get("alert_only")), ("high", None))
        self.assertIsNone(self.r.protected_reason(curl, {}))

    def test_accepting_a_whole_directory_or_what_a_program_starts(self):
        from arx import config
        config.write_json(self.p._state_path(), {"subjects": self._subjects()})
        self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/lib/app/plugins/a", "dir"))
        self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/bin/backup-tool", "children"))
        subjects = self.p.load()["subjects"]
        child = dict(unit="system.slice/app.service", parent_exe="/usr/sbin/app", parent_user="app")
        self.assertEqual(self._events(subjects, self._ev(**child, exe="/usr/lib/app/plugins/b"),
                                      self._ev(**{**child, "parent_exe": "/usr/bin/backup-tool"}, exe="/usr/bin/gzip")), [])
        self.assertEqual(len(self._events(subjects, self._ev(**child, exe="/usr/lib/app/other/c"))), 1)
        self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/bin/convert", "dir"))
        self.assertNotIn("/usr/bin/*", self.p.load()["subjects"]["system.slice/app.service"].get("exec_patterns"))

    def test_job_runners_are_not_profiled_and_a_service_watched_before_this_learns_first(self):
        cron = self._subjects(unit="cron.service")
        self.assertEqual(self._events(cron, self._ev(unit="system.slice/cron.service", parent_exe="/usr/sbin/cron",
                                                     exe="/home/ana/job.sh")), [])
        old = self._subjects(until=None)
        child = self._ev(unit="system.slice/app.service", parent_exe="/usr/sbin/app", exe="/usr/bin/new")
        self.assertEqual(self._events(old, child), [])  # estrena su propia ventana: aprende
        self.assertEqual(old["system.slice/app.service"]["execs"], ["/usr/bin/new"])

    def test_per_connection_sshd_instances_share_one_alert(self):
        a = self._events({}, self._ev(preauth=True, unit="system.slice/system-sshd.slice/sshd@1-2:22-3:4.service"))[0]
        b = self._events({}, self._ev(preauth=True, pid=4343, unit="system.slice/system-sshd.slice/sshd@9-8:22-7:6.service"))[0]
        self.assertEqual(a["fp_key"], b["fp_key"])
        self.assertIn("sshd@.service", a["fp_key"])

    def test_the_sshd_finding_is_critical_and_keeps_the_freeze(self):
        found = self._events({}, self._ev(preauth=True, stopped=True))
        self.assertEqual((found[0]["sev"], found[0]["target"]["stopped"]), ("crit", True))
        self.assertIn("sshd, before authenticating anyone, ran /usr/bin/dash", found[0]["detail"])
        self.assertEqual(found[0]["item"], "system.slice/ssh.service|/usr/bin/dash")

    def test_the_response_is_for_that_process_only(self):
        import signal
        kills, scopes = [], []
        for name, value in [("_is_linux_root", lambda: True), ("_can_confine", lambda: True),
                            ("_cgroup_of", lambda pid: "system.slice/app.service"),
                            ("_adopt_into_scope", lambda pid, also=None: scopes.append(pid) or {
                                "scope": f"arxconfine-{pid}.scope", "path": f"arxconfine.slice/arxconfine-{pid}.scope",
                                "set": "confined2", "pid": pid})]:
            p = mock.patch.object(self.r, name, value)
            p.start()
            self.addCleanup(p.stop)
        for obj, name, value in [(self.x, "same_process", lambda pid, exe, start: True),
                                 (self.r.os, "kill", lambda pid, sig: kills.append((pid, sig)))]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        f = self._events(self._subjects(), self._ev(unit="system.slice/app.service", parent_exe="/usr/sbin/app",
                                                    exe="/usr/bin/new", parent_user="app"))[0]
        o = self.r.handle(f, enforce=True, cfg={})
        self.assertEqual((scopes, kills), ([4242], []))  # sin señales de daño: sin red, sigue corriendo
        self.assertIn("pid 4242 (/usr/bin/new) without network", o["status"])
        blk = self.r._load_blocks()[0]
        self.assertTrue(blk["revert"]["pid_only"])
        self.assertEqual(self.r._extend_containment(blk), 0)  # nunca «todos los /usr/bin/new del host»
        again = self._events(self._subjects(), self._ev(unit="system.slice/app.service", pid=4444, start=900,
                                                        parent_exe="/usr/sbin/app", exe="/usr/bin/new", parent_user="app"))[0]
        o2 = self.r.handle(again, enforce=True, cfg={})
        self.assertFalse(o2["new"])  # el mismo aviso, sin repetirse
        self.assertEqual(scopes, [4242, 4444])  # pero el proceso nuevo también queda sin red
        self.r.handle(again, enforce=True, cfg={})
        self.assertEqual(scopes, [4242, 4444])  # y no dos veces
        harmful = self._events(self._subjects(), self._ev(unit="system.slice/app.service", pid=4343,
                                                          parent_exe="/usr/sbin/app", exe="/tmp/x", parent_user="app"))[0]
        self.r.handle(harmful, enforce=True, cfg={})
        self.assertIn((4343, signal.SIGSTOP), kills)
        with mock.patch.object(self.x, "same_process", lambda pid, exe, start: False), \
                mock.patch.object(self.x, "exe_now_if_same_birth", lambda pid, start: None):
            gone = {**f, "fp_key": "otro", "target": {**f["target"], "pid": 5000}}
            self.assertIn("no longer alive", self.r.handle(gone, enforce=True, cfg={})["status"])

    def test_an_exec_transition_does_not_save_the_flagged_process(self):
        """B52: `bash -c 'sleep 60'` hace exec en el mismo pid en microsegundos; la contención
        apuntaba al exe de nacimiento, veía «proceso ya no vivo» y el comando completaba su minuto."""
        import signal
        kills, scopes = [], []
        for obj, name, value in [(self.r, "_is_linux_root", lambda: True),
                                 (self.r, "_can_confine", lambda: True),
                                 (self.r, "_cgroup_of", lambda pid: "system.slice/app.service"),
                                 (self.r, "_freeze_cgroup", lambda path, on: True),
                                 (self.r, "_adopt_into_scope", lambda pid, also=None: scopes.append(pid) or {
                                     "scope": f"arxconfine-{pid}.scope",
                                     "path": f"arxconfine.slice/arxconfine-{pid}.scope",
                                     "set": "confined2", "pid": pid}),
                                 (self.x, "same_process", lambda pid, exe, start: False),  # ya no corre bash…
                                 (self.x, "exe_now_if_same_birth", lambda pid, start: "/usr/bin/sleep"),  # …corre sleep
                                 (self.x, "freeze_family", lambda pid: []),
                                 (self.r.os, "kill", lambda pid, sig: kills.append((pid, sig)))]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        f = self._events(self._subjects(), self._ev(unit="system.slice/app.service", pid=4242, start=900,
                                                    exe="/usr/bin/bash", parent_user="app"))[0]
        f["harm"] = True
        o = self.r.handle(f, enforce=True, cfg={})
        self.assertIn((4242, signal.SIGSTOP), kills)
        self.assertIn("re-exec'd as /usr/bin/sleep", o["status"])
        blk = self.r._load_blocks()[0]
        self.assertEqual(blk["revert"]["exe"], "/usr/bin/sleep")  # el SIGCONT compara contra lo que corre AHORA
        self.assertEqual(scopes, [4242])

    def test_exe_now_if_same_birth_distinguishes_exec_transition_from_pid_reuse(self):
        with mock.patch.object(self.x, "_stat", lambda pid: (1, 900)), \
                mock.patch.object(self.x.os, "readlink", lambda path: "/usr/bin/sleep"):
            self.assertEqual(self.x.exe_now_if_same_birth(4242, 900), "/usr/bin/sleep")
        with mock.patch.object(self.x, "_stat", lambda pid: (1, 901)):  # otro inicio: pid reutilizado
            self.assertIsNone(self.x.exe_now_if_same_birth(4242, 900))
        with mock.patch.object(self.x, "_stat", lambda pid: None):  # muerto
            self.assertIsNone(self.x.exe_now_if_same_birth(4242, 900))

    def test_what_it_already_started_is_frozen_too(self):
        """Lab xz: `sh -c` crea su hijo en menos de un milisegundo; congelar solo al padre no basta."""
        import signal
        tree = {4242: [5000], 5000: [5001]}
        stopped = []
        with mock.patch.object(self.x, "descendants", lambda pid, _until=None: [c for p in (4242, 5000) for c in tree.get(p, [])]), \
                mock.patch.object(self.x, "_stat", lambda pid: (0, 100 + pid)), \
                mock.patch.object(self.x.os, "readlink", lambda path: "/usr/bin/sleep" if "5001" in path else "/usr/bin/dash"), \
                mock.patch.object(self.x.os, "kill", lambda pid, sig: stopped.append((pid, sig))):
            family = self.x.freeze_family(4242)
        self.assertEqual([m["pid"] for m in family], [5000, 5001])
        self.assertEqual(stopped, [(5000, signal.SIGSTOP), (5001, signal.SIGSTOP)])
        revert = {"tool": "confine", "exe": "/usr/bin/dash", "pid_only": True, "units": [], "scopes": [],
                  "stopped": [4242, 5000, 5001], "stopped_exes": {"5000": "/usr/bin/dash", "5001": "/usr/bin/sleep"}}
        resumed = []
        with mock.patch.object(self.r.os, "readlink", lambda path: "/usr/bin/sleep" if "5001" in path else "/usr/bin/dash"), \
                mock.patch.object(self.r.os, "kill", lambda pid, sig: resumed.append(pid)):
            self.r._release_confinement(revert)
        self.assertEqual(resumed, [4242, 5000, 5001])  # cada uno, comprobado con su propio programa

    def _freeze_with_own_clock(self, descendants, step):
        """freeze_family con un reloj propio: cada _stat lo adelanta `step` segundos; la carga del equipo no cuenta."""
        now = [0.0]

        def stat(pid):
            now[0] += step
            return (0, pid)
        clock = mock.Mock(wraps=time)
        clock.monotonic = lambda: now[0]
        with mock.patch.object(self.x, "time", clock), mock.patch.object(self.x, "descendants", descendants), \
                mock.patch.object(self.x, "_stat", stat), \
                mock.patch.object(self.x.os, "readlink", lambda path: "/usr/bin/sleep"), \
                mock.patch.object(self.x.procsig, "send", lambda *a, **k: True):
            return self.x.freeze_family(4242)

    def test_a_fork_loop_cannot_hang_arx(self):
        """A#7: el repaso de /proc tiene tope de procesos y de tiempo; lo que quede lo atrapa el cgroup congelado."""
        many = list(range(6000, 9000))
        self.assertEqual(len(self._freeze_with_own_clock(lambda pid, _until: many, 0.0)), self.x.MAX_FAMILY)
        born = iter(range(6000, 9000))          # en cada repaso aparecen dos más
        family = self._freeze_with_own_clock(lambda pid, _until: [next(born), next(born)], self.x.FREEZE_BUDGET_S * 0.6)
        self.assertEqual([m["pid"] for m in family], [6000, 6001])          # gastado el tiempo, no sigue

    def test_the_isolated_scope_is_frozen_so_no_outside_sigcont_wakes_it(self):
        froze = []
        for name, value in [("_is_linux_root", lambda: True), ("_can_confine", lambda: True),
                            ("_cgroup_of", lambda pid: "system.slice/ssh.service"),
                            ("_freeze_cgroup", lambda path, on: froze.append((path, on)) or True),
                            ("_adopt_into_scope", lambda pid, also=None: {
                                "scope": f"arxconfine-{pid}.scope", "path": f"arxconfine.slice/arxconfine-{pid}.scope",
                                "set": "confined2", "pid": pid})]:
            p = mock.patch.object(self.r, name, value)
            p.start()
            self.addCleanup(p.stop)
        with mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                mock.patch.object(self.r.os, "kill", lambda pid, sig: None):
            self.r.handle(self._events({}, self._ev(preauth=True, stopped=True))[0], enforce=True, cfg={})
        self.assertEqual(froze, [("arxconfine.slice/arxconfine-4242.scope", True)])
        revert = self.r._load_blocks()[0]["revert"]
        self.assertEqual(revert["frozen_cgroups"], ["arxconfine.slice/arxconfine-4242.scope"])
        with mock.patch.object(self.r.os, "readlink", lambda path: "/usr/bin/dash"), \
                mock.patch.object(self.r.os, "kill", lambda pid, sig: None), \
                mock.patch.object(self.r, "_nft_cgroup", lambda *a: True):
            self.r._release_confinement(revert)
        self.assertEqual(froze[-1], ("arxconfine.slice/arxconfine-4242.scope", False))

    def test_the_watcher_freezes_the_scope_itself_and_the_sweep_only_records_it(self):
        """Lab xz: entre el SIGSTOP y el barrido, un cómplice podía despertarlos con SIGCONT.
        B45 (F2): el registro es en caliente — un `systemctl stop arx` antes del barrido ya no lo
        pierde — y el barrido no lo cuenta dos veces."""
        scope = {"scope": "arxconfine-4242.scope", "path": "arxconfine.slice/arxconfine-4242.scope",
                 "set": "confined2", "pid": 4242}
        froze, adopted = [], []
        for name, value in [("_is_linux_root", lambda: True), ("_can_confine", lambda: True),
                            ("_cgroup_of", lambda pid: scope["path"]),
                            ("_adopt_into_scope", lambda pid, also=None: adopted.append(pid) or dict(scope)),
                            ("_freeze_cgroup", lambda path, on: froze.append((path, on)) or True)]:
            p = mock.patch.object(self.r, name, value)
            p.start()
            self.addCleanup(p.stop)
        with mock.patch.object(self.x, "describe", lambda pid, root: self._ev()), \
                mock.patch.object(self.x, "sshd_allowed", lambda refresh=False, hot=False: set()), \
                mock.patch.object(self.x, "sshd_sure", lambda: True), \
                mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                mock.patch.object(self.x, "freeze_family", lambda pid: []), \
                mock.patch.object(self.x.os, "kill", lambda pid, sig: None), \
                mock.patch.dict(self.x._state, {"confine": True}):
            ev = self.x.handle_pid(4242, "", lambda: True)
        self.assertEqual((ev["scope"]["path"], ev["scope_frozen"]), (scope["path"], True))
        self.assertEqual(froze, [(scope["path"], True)])
        self.assertEqual(adopted, [4242])
        self.assertTrue(ev.get("handled_hot"))  # registrado YA, en el hilo del vigilante
        revert = self.r._load_blocks()[0]["revert"]  # sin esperar al barrido
        self.assertEqual((revert["scopes"][0]["path"], revert["frozen_cgroups"]), (scope["path"], [scope["path"]]))
        self.x.drain()
        self.assertEqual(self._events({}, ev), [])  # el barrido no lo cuenta dos veces

    def test_hot_verdict_only_for_watched_services_and_unknown_execs(self):
        """B44 (F2): la reverse shell apareció +54 s tarde, en otra ventana. Con el servicio en «watch»,
        una shell o un descargador de su usuario de servicio se congela en el hilo del vigilante;
        lo ya conocido por el perfil o fuera de «watch», jamás."""
        from arx.modules import profile
        ev = self._ev(unit="system.slice/web.service", exe="/usr/bin/curl",
                      parent_exe="/usr/sbin/nginx", parent_user="www-data")
        s = {"unit": "web.service", "execs": []}
        profile._HOT.clear()
        profile._HOT["system.slice/web.service"] = s  # la clave es el cgroup, como en ev["unit"]
        self.addCleanup(profile._HOT.clear)
        self.assertEqual(profile.hot_verdict(ev), "webshell")
        s["execs"] = ["/usr/bin/curl"]  # ya lo conocía el perfil: nunca en caliente
        self.assertIsNone(profile.hot_verdict(ev))
        profile._HOT.clear()  # el servicio no está en «watch»: al barrido, como siempre
        self.assertIsNone(profile.hot_verdict(ev))

    def test_a_webshell_under_a_watched_service_is_frozen_on_the_spot(self):
        """B44: integración con handle_pid: veredicto caliente → congelado y registrado YA."""
        from arx.modules import profile
        scope = {"scope": "arxconfine-4242.scope", "path": "arxconfine.slice/arxconfine-4242.scope",
                 "set": "confined2", "pid": 4242}
        froze = []
        for name, value in [("_is_linux_root", lambda: True), ("_can_confine", lambda: True),
                            ("_cgroup_of", lambda pid: scope["path"]),
                            ("_adopt_into_scope", lambda pid, also=None: dict(scope)),
                            ("_freeze_cgroup", lambda path, on: froze.append((path, on)) or True)]:
            p = mock.patch.object(self.r, name, value)
            p.start()
            self.addCleanup(p.stop)
        profile._HOT.clear()
        profile._HOT["system.slice/web.service"] = {"unit": "web.service", "execs": []}
        self.addCleanup(profile._HOT.clear)
        self.x.set_hot_verdict(profile.hot_verdict)
        self.addCleanup(self.x.set_hot_verdict, None)
        with mock.patch.object(self.x, "describe", lambda pid, root: self._ev(
                unit="system.slice/web.service", exe="/usr/bin/curl",
                parent_exe="/usr/sbin/nginx", parent_user="www-data")), \
                mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                mock.patch.object(self.x, "freeze_family", lambda pid: []), \
                mock.patch.object(self.x.os, "kill", lambda pid, sig: None), \
                mock.patch.dict(self.x._state, {"confine": True}):
            ev = self.x.handle_pid(4242, "", lambda: True)
        self.assertTrue(ev["stopped"])
        self.assertTrue(ev.get("handled_hot"))
        self.assertEqual(self.r._load_blocks()[0]["revert"]["scopes"][0]["path"], scope["path"])
        self.assertEqual(self._events({}, ev), [])  # y el barrido no lo repite

    def test_what_the_watcher_froze_does_not_spend_the_brake(self):
        """B48 (F2): el freno se gastó en la preparación y la campaña corrió en «solo observo».
        Lo que el vigilante ya congeló se registra y es liberable sin gastar el cupo."""
        from arx.modules import execwatch
        noted = []
        for name, value in [("_is_linux_root", lambda: True), ("_can_confine", lambda: False),
                            ("_cgroup_of", lambda pid: "system.slice/app.service"),
                            ("_note_action", lambda now=None, budget="", finding=None: noted.append(now))]:
            p = mock.patch.object(self.r, name, value)
            p.start()
            self.addCleanup(p.stop)
        f = {"kind": "unexpected_exec", "sev": "high", "detail": "x", "fp_key": "k|t|i",
             "set": "unexpected_exec", "item": "/tmp/x",
             "target": {"pid": 4242, "start": 7, "exe": "/tmp/x", "stopped": True}}
        with mock.patch.object(execwatch, "same_process", lambda pid, exe, start: True):
            o = self.r.handle(f, enforce=True, cfg={})
        self.assertEqual(noted, [])  # congelado por el vigilante: no gasta cupo
        self.assertIn("4242", o["status"])
        f2 = {**f, "fp_key": "k|t|j", "item": "/tmp/y",  # la misma acción sin congelar sí que cuenta
              "target": {"pid": 4243, "start": 7, "exe": "/tmp/y"}}
        with mock.patch.object(execwatch, "same_process", lambda pid, exe, start: True), \
                mock.patch.object(self.r.os, "kill", lambda pid, sig: None):
            self.r.handle(f2, enforce=True, cfg={})
        self.assertEqual(len(noted), 1)

    def test_only_arx_scopes_can_be_frozen(self):

        for path in ("system.slice/ssh.service", "user.slice", "arxconfine.slice/../system.slice", "/"):
            self.assertFalse(self.r._freeze_cgroup(path, True), path)

    def test_what_the_watcher_froze_is_registered_even_with_the_brake_on(self):
        for name, value in [("_is_linux_root", lambda: True), ("_can_confine", lambda: False),
                            ("_cgroup_of", lambda pid: "system.slice/ssh.service"),
                            ("breaker_tripped", lambda now=None, sev=None, finding=None: True)]:
            p = mock.patch.object(self.r, name, value)
            p.start()
            self.addCleanup(p.stop)
        with mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                mock.patch.object(self.r.os, "kill", lambda pid, sig: None):
            o = self.r.handle(self._events({}, self._ev(preauth=True, stopped=True))[0], enforce=True, cfg={})
        self.assertIn("pid 4242 suspended", o["status"])
        self.assertEqual(self.r._load_blocks()[0]["revert"]["stopped"], [4242])

    def test_accepting_teaches_the_service_or_sshd(self):
        from arx import config
        config.write_json(self.p._state_path(), {"subjects": self._subjects()})
        self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/bin/new"))
        self.assertTrue(self.p.accept_exec("system.slice/ssh.service|/usr/local/bin/akc"))
        st = self.p.load()
        self.assertIn("/usr/bin/new", st["subjects"]["system.slice/app.service"]["execs"])
        self.assertEqual(st["sshd_allowed"], ["/usr/local/bin/akc"])
        self.assertFalse(self.p.accept_exec("../etc|/x"))
        # Debian 13: sshd por conexión, bajo system-sshd.slice (antes no se guardaba: el login seguía congelado)
        self.assertTrue(self.p.accept_exec("system.slice/system-sshd.slice/sshd@3-10.0.0.1:22-10.0.0.2:5555.service"
                                           "|/usr/local/bin/akc2"))
        self.assertIn("/usr/local/bin/akc2", self.p.load()["sshd_allowed"])
        self.assertFalse(self.p.accept_exec("system.slice/system-sshd.slice/../x.service|/x"))

    def test_an_exec_accepted_by_another_process_counts_before_the_next_sweep(self):
        """F4: `arx accept` corre en otro proceso. _HOT es una copia del último barrido; sin releer
        el perfil, un bash ya aceptado vuelve a congelarse si se ejecuta antes del barrido siguiente."""
        from arx import config
        config.write_json(self.p._state_path(), {"subjects": self._subjects()})
        self.p._HOT.clear()
        self.p._HOT.update(self._subjects())  # la copia caliente todavía no conoce la aceptación
        self.addCleanup(self.p._HOT.clear)
        ev = self._ev(unit="system.slice/app.service", exe="/usr/bin/bash",
                      parent_exe="/usr/sbin/nginx", parent_user="www-data")
        self.assertEqual(self.p.hot_verdict(ev), "webshell")
        self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/bin/bash"))
        self.assertIsNone(self.p.hot_verdict(ev))

    def test_hot_acceptance_honours_exact_directory_and_children_scopes_with_negative_controls(self):
        """B58: la recarga entre procesos no puede limitarse al exec exacto ni blanquear rutas hermanas."""
        from arx import config
        config.write_json(self.p._state_path(), {"subjects": self._subjects()})
        self.p._HOT.clear()
        self.p._HOT.update(self._subjects())
        self.addCleanup(self.p._HOT.clear)
        web = dict(unit="system.slice/app.service", parent_exe="/usr/sbin/nginx", parent_user="www-data")

        exact = self._ev(**web, exe="/usr/bin/bash")
        self.assertEqual(self.p.hot_verdict(exact), "webshell")
        self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/bin/bash"))
        self.assertIsNone(self.p.hot_verdict(exact))
        self.assertEqual(self.p.hot_verdict(self._ev(**web, exe="/usr/bin/curl")), "webshell")

        self.assertTrue(self.p.accept_exec("system.slice/app.service|/opt/app/tools/bash", "dir"))
        self.assertIsNone(self.p.hot_verdict(self._ev(**web, exe="/opt/app/tools/curl")))
        self.assertEqual(self.p.hot_verdict(self._ev(**web, exe="/opt/app/other/curl")), "webshell")

        child = self._ev(**web, exe="/usr/bin/curl")
        self.assertEqual(self.p.hot_verdict(child), "webshell")
        self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/sbin/nginx", "children"))
        self.assertIsNone(self.p.hot_verdict(child))
        self.assertEqual(self.p.hot_verdict(self._ev(**{**web, "parent_exe": "/usr/sbin/apache2"},
                                                     exe="/usr/bin/wget")), "webshell")

    def test_hot_profile_cache_uses_file_identity_and_fails_closed_on_missing_or_bad_json(self):
        """B58: una copia sin cambios se reutiliza; rename a igual mtime, borrado o JSON malo no dan confianza."""
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        from arx import config
        config.write_json(self.p._state_path(), {"subjects": self._subjects()})
        self.p._HOT.clear()
        self.p._HOT.update(self._subjects())
        self.addCleanup(self.p._HOT.clear)
        self.p._HOT_DISK.update(path=None, stamp=None, subjects={})
        self.addCleanup(self.p._HOT_DISK.update, path=None, stamp=None, subjects={})
        ev = self._ev(unit="system.slice/app.service", exe="/usr/bin/bash",
                      parent_exe="/usr/sbin/nginx", parent_user="www-data")
        original_load = self.p.load
        with mock.patch.object(self.p, "load", wraps=original_load) as load:
            self.assertEqual(self.p.hot_verdict(ev), "webshell")
            self.assertEqual(self.p.hot_verdict(ev), "webshell")
            self.assertEqual(load.call_count, 1)
            st = os.stat(self.p._state_path())
            self.assertTrue(self.p.accept_exec("system.slice/app.service|/usr/bin/bash"))
            os.utime(self.p._state_path(), ns=(st.st_atime_ns, st.st_mtime_ns))  # mismo mtime: inode nuevo igualmente
            load.reset_mock()  # la escritura de accept también consulta el estado: medir solo la vía caliente
            self.assertIsNone(self.p.hot_verdict(ev))
            self.assertEqual(load.call_count, 1)
        os.unlink(self.p._state_path())
        self.p._HOT.update(self._subjects())  # la copia caliente vuelve a no conocer la aceptación
        self.assertEqual(self.p.hot_verdict(ev), "webshell")
        open(self.p._state_path(), "w").write("{bad json")
        self.assertEqual(self.p.hot_verdict(ev), "webshell")

    def test_an_accepted_sshd_command_counts_at_the_next_login_without_waiting(self):
        """A#11 (lab Debian 13): `arx accept` corre en otro proceso; sin esto, cada login hasta el barrido
        siguiente se congelaba otra vez. En el camino caliente, solo un stat."""
        import time as _time
        from arx.modules import execwatch
        execwatch._allow.update(at=_time.monotonic(), paths={"/usr/sbin/unix_chkpwd"}, sure=True, stamps={},
                                accepted_at=None, accepted=set())
        self.addCleanup(execwatch._allow.update, at=0.0, paths=set(), sure=False, stamps={})
        self.assertNotIn("/usr/local/bin/akc3", execwatch.sshd_allowed(hot=True))
        self.assertTrue(self.p.accept_exec("system.slice/system-sshd.slice/sshd@4-1:22-2:5.service|/usr/local/bin/akc3"))
        with mock.patch.object(execwatch.subprocess, "run", side_effect=AssertionError("sshd -T en caliente")):
            self.assertIn("/usr/local/bin/akc3", execwatch.sshd_allowed(hot=True))

    def test_a_keys_command_alert_accepts_its_script_never_the_bare_shell(self):
        ev = {"pid": 1, "start": 1, "exe": "/usr/bin/dash", "unit": "system.slice/ssh.service", "user": "nobody",
              "argv": ["/bin/sh", "/usr/local/bin/new-akc"], "preauth": True, "sure": True, "akc_unknown": True,
              "akc_learn": "/usr/local/bin/new-akc"}
        f = self.p._exec_finding(ev, "sshd")
        self.assertEqual(f["item"], "system.slice/ssh.service|/usr/local/bin/new-akc")
        self.assertTrue(f["fp_key"].endswith("|/usr/local/bin/new-akc"))
        self.assertTrue(f["target"]["alert_only"])
        from arx.modules import execwatch
        with mock.patch.object(self.p, "load", lambda: {"sshd_allowed": ["/usr/local/bin/new-akc"]}), \
                mock.patch.object(execwatch.subprocess, "run", side_effect=OSError):
            allowed = execwatch.sshd_allowed(refresh=True)
        self.assertIn("akc:/usr/local/bin/new-akc", allowed)  # aceptado: vale también con el usuario de claves


class DnsWatchTests(unittest.TestCase):
    """F18.3: qué dominios consulta cada servicio; uno nuevo se avisa, uno con pinta de generado, más."""

    def setUp(self):
        _isolate(self)
        from arx import i18n
        from arx.modules import dnswatch, profile
        self.d, self.p = dnswatch, profile
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")

    def _query(self, name, v6=False):
        import struct
        q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
        dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q
        udp = struct.pack("!HHHH", 40000, 53, 8 + len(dns), 0) + dns
        if v6:
            return bytes([0x60, 0, 0, 0]) + struct.pack("!HBB", len(udp), 17, 64) + b"\0" * 32 + udp
        return bytes([0x45, 0]) + struct.pack("!H", 20 + len(udp)) + b"\0" * 5 + bytes([17]) + b"\0" * 10 + udp

    def _nflog(self, prefix, payload):
        import struct

        def attr(t, v):
            raw = struct.pack("=HH", 4 + len(v), t) + v
            return raw + b"\0" * ((-len(raw)) % 4)
        body = struct.pack("=BBH", 2, 0, 0) + attr(10, prefix.encode() + b"\0") + attr(9, payload)
        return struct.pack("=IHHII", 16 + len(body), 4 << 8, 0, 0, 0) + body

    def test_the_query_name_is_read_from_ipv4_and_ipv6(self):
        self.assertEqual(self.d.qname(self._query("api.Example.com")), "api.example.com")
        self.assertEqual(self.d.qname(self._query("x.example.org", v6=True)), "x.example.org")
        self.assertIsNone(self.d.qname(b"\x45\x00garbage"))

    def test_each_service_is_named_by_its_nflog_prefix(self):
        raw = self._nflog("arxdns:app.service", self._query("a.b.c")) + self._nflog("other", self._query("x.y"))
        self.assertEqual([u for u, _ in self.d.parse(raw)], ["app.service"])

    def test_learning_is_by_registrable_domain_and_dga_is_conservative(self):
        self.assertEqual(self.d.registrable("d3x9a.cloudfront.net"), "cloudfront.net")
        self.assertEqual(self.d.registrable("www.example.co.uk"), "example.co.uk")
        for real in ("googleapis.com", "cloudfront.net", "ubuntu.com", "letsencrypt.org", "microsoftonline.com",
                     "githubusercontent.com", "amazonaws.com", "akamaiedge.net"):
            self.assertFalse(self.d.dga_like(real), real)
        for dga in ("xk3j9qz7vw2mrt8p.com", "qwrtzpsdfghjklmn.net", "a8f3k2m9x7q1z4w6.biz"):
            self.assertTrue(self.d.dga_like(dga), dga)
        self.assertTrue(self.d.ignored("1.0.168.192.in-addr.arpa"))

    def test_one_rule_per_service_with_its_prefix(self):
        text = self.d.rules_text(["system.slice/app.service"])
        self.assertIn('socket cgroupv2 level 2 "system.slice/app.service" log prefix "arxdns:app.service" group 7', text)
        self.assertTrue(text.startswith("flush chain inet arx dnslog"))

    def _run(self, subjects, *events, now=None):
        with mock.patch.object(self.d, "drain", lambda: list(events)), mock.patch.object(self.d, "sync", lambda p, sig: None), \
                mock.patch.object(self.p, "_cgroup_exists", lambda path: True):
            return self.p._dns_events(subjects, now or datetime(2026, 11, 6, tzinfo=timezone.utc), {})

    def test_it_learns_while_observing_and_then_a_new_domain_is_reported(self):
        s = {"system.slice/app.service": {"unit": "app.service", "status": "observing", "dest": {}}}
        self.assertEqual(self._run(s, ("app.service", "api.example.com"), ("app.service", "x.cdn.example.com")), [])
        self.assertEqual(s["system.slice/app.service"]["domains"], ["example.com"])
        s["system.slice/app.service"].update(status="watching", dns_until="2026-11-01T00:00:00+00:00")
        found = self._run(s, ("app.service", "other.example.com"), ("app.service", "new.example.org"),
                          ("app.service", "xk3j9qz7vw2mrt8p.com"))
        self.assertEqual([(f["sev"], f["item"]) for f in found],
                         [("med", "system.slice/app.service|example.org"), ("high", "system.slice/app.service|xk3j9qz7vw2mrt8p.com")])
        self.assertIn("looks machine-generated", found[1]["detail"])
        from arx import config
        config.write_json(self.p._state_path(), {"subjects": s})
        self.assertTrue(self.p.accept_domain("system.slice/app.service|example.org"))
        self.assertIn("example.org", self.p.load()["subjects"]["system.slice/app.service"]["domains"])


class InjectedLibraryAndSensitiveFileTests(unittest.TestCase):
    """F18.4: una librería inyectada en un servicio, o un servicio que abre llaves que nunca abrió."""

    NOW = datetime(2026, 11, 6, tzinfo=timezone.utc)

    def setUp(self):
        _isolate(self)
        from arx import i18n
        from arx.modules import filewatch, profile, provenance, response
        self.p, self.f, self.prov, self.r = profile, filewatch, provenance, response
        self.f._pending.clear()
        self.addCleanup(self.f._pending.clear)
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        owned = {"/usr/lib/x86_64-linux-gnu/libc.so.6": "libc6", "/usr/lib/x86_64-linux-gnu/libbz2.so.1.0": "libbz2"}
        p = mock.patch.object(provenance, "package_of", lambda path: owned.get(path))
        p.start()
        self.addCleanup(p.stop)

    def test_what_counts_as_injected(self):
        learned = {"/usr/local/lib/python3.12/dist-packages/numpy/core/_a.so"}
        self.assertTrue(self.p._suspect_lib("/dev/shm/x.so", learned))
        self.assertTrue(self.p._suspect_lib("/opt/app/.hidden/x.so", learned))
        self.assertFalse(self.p._suspect_lib("/usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)", learned))  # tras apt upgrade
        self.assertFalse(self.p._suspect_lib("/usr/local/lib/python3.12/dist-packages/numpy/linalg/_b.so", learned))
        self.assertTrue(self.p._suspect_lib("/opt/evil/libx.so", learned))

    def test_an_ephemeral_reader_of_a_sensitive_file_is_named_by_its_recent_exec(self):
        """B57/B59: el open se permite tras capturar (pid, nacimiento); el exec reciente exige ambos."""
        from arx.modules import execwatch
        ev = {"pid": 4242, "start": 1, "exe": "/usr/bin/cat", "unit": "system.slice/app.service",
              "user": "www-data"}
        self.f._events.clear()
        self.addCleanup(self.f._events.clear)
        with mock.patch.object(execwatch, "describe", lambda pid, root: None), \
                mock.patch.object(execwatch, "recent_exec", lambda pid, start: dict(ev)):
            got = self.f._record(4242, 1, "/home/u/.ssh/id_rsa", "")
        self.assertEqual(got["file"], "/home/u/.ssh/id_rsa")
        self.assertIn(got, list(self.f._events))
        with mock.patch.object(execwatch, "describe", lambda pid, root: None), \
                mock.patch.object(execwatch, "recent_exec", lambda pid, start: None):
            self.assertIsNone(self.f._record(4242, 1, "/home/u/.ssh/id_rsa", ""))

    def test_a_reused_pid_cannot_inherit_the_identity_of_a_sensitive_file_reader(self):
        from arx.modules import execwatch
        self.f._events.clear()
        self.addCleanup(self.f._events.clear)
        reused = {"pid": 4242, "start": 2, "exe": "/usr/bin/cat", "unit": "system.slice/app.service"}
        with mock.patch.object(execwatch, "describe", lambda pid, root: dict(reused)), \
                mock.patch.object(execwatch, "recent_exec", mock.Mock(return_value=None)) as recent:
            self.assertIsNone(self.f._record(4242, 1, "/etc/shadow", ""))
        recent.assert_called_once_with(4242, 1)

    def test_sensitive_open_is_allowed_and_closed_even_if_attribution_fails(self):
        import struct
        efd = os.open(os.devnull, os.O_RDONLY)          # uno abierto de verdad: su número no se lo dan a otro mientras tanto
        self.addCleanup(os.close, efd)
        self.f._state.update(fd=10, running=True)
        self.addCleanup(self.f._state.update, running=False, fd=-1)
        errors = self.f._state["errors"]
        real_close = os.close
        with mock.patch.object(self.f, "_record", side_effect=OSError("gone")) as record, \
                mock.patch.object(self.f.os, "write", return_value=8) as write, \
                mock.patch.object(self.f.os, "close", side_effect=lambda fd: fd == efd or real_close(fd)) as close:
            self.f._permission(10, efd, 4242, "/etc/shadow", 1, "")
            self.assertEqual(self.f.drain(), [])
        write.assert_called_once_with(10, struct.pack("=iI", efd, self.f.FAN_ALLOW))
        self.assertEqual(close.call_args_list.count(mock.call(efd)), 1)
        record.assert_called_once_with(4242, 1, "/etc/shadow", "")
        self.assertEqual(self.f._state["errors"], errors + 1)

    def test_sensitive_permission_is_released_before_live_proc_attribution(self):
        """Ninguna lectura de /proc puede retener el open que la está bloqueando en el kernel."""
        self.f._state.update(fd=10, running=True)
        self.addCleanup(self.f._state.update, running=False, fd=-1)
        order = []
        efd = os.open(os.devnull, os.O_RDONLY)
        with mock.patch.object(self.f, "_respond", side_effect=lambda fd, efd: order.append("allow") or True), \
                mock.patch.object(self.f, "_record", side_effect=lambda *args: order.append("record")):
            self.f._permission(10, efd, 4242, "/etc/shadow", 1, "")
            self.assertEqual(order, ["allow"])
            self.f.drain()
        self.assertEqual(order, ["allow", "record"])

    def test_file_listener_marks_in_the_watched_thread_and_closes_on_an_unexpected_exit(self):
        self.f._state.update(fd=10, running=True, marks=[], failed=[])
        self.addCleanup(self.f._state.update, running=False, fd=-1)
        ready = self.f.threading.Event()
        order = []
        with mock.patch.object(self.f, "_mark") as mark, \
                mock.patch.object(self.f.select, "poll", side_effect=RuntimeError("reader died")), \
                mock.patch.object(self.f, "_close", side_effect=lambda fd: order.append(("close", fd))), \
                mock.patch.object(self.f.fanfd, "release", side_effect=lambda fd: order.append(("release", fd))):
            mark.side_effect = lambda libc, fd: self.f._state.update(marks=["/etc/shadow"], failed=[])
            with self.assertRaises(RuntimeError):
                self.f._listen(None, 10, "", ready)
        mark.assert_called_once_with(None, 10)
        self.assertTrue(ready.is_set())
        self.assertEqual(order, [("close", 10), ("release", 10)])  # suelta el grupo y, después, su número

    def test_file_start_delegates_marking_to_the_watched_listener_and_requests_nonblock(self):
        class InlineThread:
            def __init__(self, target, args=(), name=None, daemon=None):
                self.target, self.args = target, args

            def start(self):
                self.target(*self.args)

        def listener(libc, fd, root, ready):
            self.f._state["marks"] = ["/etc/shadow"]
            ready.set()

        old_state = dict(self.f._state)
        self.addCleanup(self.f._state.update, old_state)
        self.addCleanup(self.f._state.clear)
        self.f._state.update(running=False, fd=-1, mode="off")
        libc = mock.Mock()
        libc.fanotify_init.return_value = 10
        with mock.patch.object(self.f, "_libc", return_value=libc), \
                mock.patch.object(self.f, "_mark") as mark, \
                mock.patch.object(self.f, "_listen", side_effect=listener), \
                mock.patch.object(self.f, "_watchdog"), \
                mock.patch.object(self.prov, "system_root", return_value=""), \
                mock.patch.object(self.f, "gate_active", return_value=False), \
                mock.patch.object(self.f.threading, "Thread", InlineThread):
            self.assertTrue(self.f.start())
        # 0.1.0: el guardián nunca retiene aperturas (un guardián congelado colgaba sudo y SSH): notificación
        libc.fanotify_init.assert_called_once_with(
            self.f.FAN_CLASS_NOTIF | self.f.FAN_CLOEXEC | self.f.FAN_NONBLOCK,
            os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
        mark.assert_not_called()

    def test_with_arx_gate_capturing_the_guard_opens_no_group_at_all(self):
        old_state = dict(self.f._state)
        self.addCleanup(self.f._state.update, old_state)
        libc = mock.Mock()
        with mock.patch.object(self.f, "_libc", return_value=libc), \
                mock.patch.object(self.f, "gate_active", return_value=True):
            self.assertTrue(self.f.start())
            self.assertEqual(self.f.refresh(), "gate")
        libc.fanotify_init.assert_not_called()
        self.assertEqual(self.f._state["mode"], "gate")

    def test_what_arx_gate_captured_reaches_the_read_profile(self):
        from arx import config
        rec = {"pid": 4242, "start": 7, "exe": "/usr/bin/cat", "unit": "system.slice/app.service", "uid": 33,
               "file": "/etc/shadow", "at": 1.0}
        with open(config.state_dir() / "gate_files.jsonl", "w") as f:
            f.write(__import__("json").dumps(rec) + "\n")
        self.f._events.clear()
        self.addCleanup(self.f._events.clear)
        got = self.f.drain()
        self.assertEqual([(e["unit"], e["file"]) for e in got], [("system.slice/app.service", "/etc/shadow")])
        self.assertEqual(self.f.drain(), [])                    # por cursor: una vez

    def test_file_close_invalidates_the_fd_without_holding_the_lock_in_the_kernel(self):
        old_state = dict(self.f._state)
        self.addCleanup(self.f._state.update, old_state)
        self.addCleanup(self.f._state.clear)
        self.f._state.update(fd=10, running=True)
        with mock.patch.object(self.f.fanfd, "retire") as retire, \
                mock.patch.object(self.f.os, "close") as close:
            retire.side_effect = lambda fd: self.assertFalse(self.f._lock.locked())
            self.f._close(10)
        retire.assert_called_once_with(10)
        close.assert_not_called()  # el número sigue ocupado hasta que el lector salga (fanfd)
        self.assertFalse(self.f._state["running"])
        self.assertEqual(self.f._state["fd"], -1)

    def test_a_failed_sensitive_open_response_closes_the_group(self):
        self.f._state.update(fd=10, running=True)
        self.addCleanup(self.f._state.update, running=False, fd=-1)
        with mock.patch.object(self.f.os, "write", side_effect=OSError("closed")), \
                mock.patch.object(self.f, "_close") as close:
            self.assertFalse(self.f._respond(10, 7))
        close.assert_called_once_with(10)

    def test_sensitive_marks_use_notification_events_and_check_every_result(self):
        self.f._state.update(fd=10, running=True)
        self.addCleanup(self.f._state.update, running=False, fd=-1)
        libc = mock.Mock()
        libc.fanotify_mark.side_effect = [0, -1]
        with mock.patch.object(self.f, "sensitive_files", return_value=["/etc/shadow", "/etc/sudoers"]):
            self.f._mark(libc, 10)
        self.assertEqual(self.f._state["marks"], ["/etc/shadow"])
        self.assertEqual(self.f._state["failed"][0]["path"], "/etc/sudoers")
        self.assertEqual(libc.fanotify_mark.call_args.args[2], self.f.FAN_OPEN)   # nunca un permiso en el guardián

    def _subjects(self, status):
        return {"system.slice/app.service": {"unit": "app.service", "status": status, "dest": {}, "extensions": [],
                                             "maps_until": "2026-11-01T00:00:00+00:00"}}

    def _libs(self, subjects, libs, pre=None):
        with mock.patch.object(self.p, "_cgroup_pids", lambda path: [4242]), \
                mock.patch.object(self.p, "_mapped_libs", lambda pid: (set(libs), pre)):
            return self.p._library_events(subjects, self.NOW, {})

    def test_libraries_are_learned_then_an_injected_one_is_critical_and_confines_the_service(self):
        s = self._subjects("observing")
        self.assertEqual(self._libs(s, ["/usr/lib/x86_64-linux-gnu/libc.so.6"]), [])
        s["system.slice/app.service"]["status"] = "watching"
        self.assertEqual(self._libs(s, ["/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/libbz2.so.1.0"]), [])
        self.assertIn("/usr/lib/x86_64-linux-gnu/libbz2.so.1.0", s["system.slice/app.service"]["maps"])  # de paquete: sin ruido
        found = self._libs(s, ["/usr/lib/x86_64-linux-gnu/libc.so.6", "/dev/shm/evil.so"], pre="/tmp/hook.so")
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("crit", "injected_library")] * 2)
        self.assertIn("app.service loaded /dev/shm/evil.so", found[0]["detail"])
        self.assertIn("LD_PRELOAD=/tmp/hook.so", found[1]["detail"])
        self.assertEqual(self.r.classify(found[0])["tier"], 1)

    def test_units_that_authenticate_users_are_not_judged_for_opening_shadow(self):
        """Lab: cron abre /etc/shadow (PAM) en cada tarea; dejarlo sin red dejaría sin red a todas."""
        s = {"system.slice/cron.service": {"unit": "cron.service", "status": "watching", "dest": {},
                                           "reads_until": "2026-11-01T00:00:00+00:00"}}
        ev = {"pid": 1, "start": 1, "exe": "/usr/sbin/cron", "unit": "system.slice/cron.service", "file": "/etc/shadow"}
        with mock.patch.object(self.f, "drain", lambda: [ev]):
            self.assertEqual(self.p._read_events(s, self.NOW, {}), [])

    def test_fanotify_events_are_parsed(self):
        import struct
        raw = struct.pack("=IBBHQii", 24, 3, 0, 24, 0x20, 7, 4242) + struct.pack("=IBBHQii", 24, 3, 0, 24, 0x20, 8, 4343)
        self.assertEqual(self.f.parse(raw), [(0x20, 7, 4242), (0x20, 8, 4343)])

    def test_a_service_opening_keys_it_never_opened_gets_that_process_isolated(self):
        s = self._subjects("observing")
        ev = {"pid": 4242, "start": 7, "exe": "/usr/sbin/app", "unit": "system.slice/app.service"}
        with mock.patch.object(self.f, "drain", lambda: [dict(ev, file="/etc/ssl/private/app.key")]):
            self.assertEqual(self.p._read_events(s, self.NOW, {}), [])
        s["system.slice/app.service"].update(status="watching", reads_until="2026-11-01T00:00:00+00:00")
        with mock.patch.object(self.f, "drain", lambda: [dict(ev, file="/etc/ssl/private/app.key"),
                                                         dict(ev, file="/etc/shadow")]):
            found = self.p._read_events(s, self.NOW, {})
        self.assertEqual([f["item"] for f in found], ["system.slice/app.service|/etc/shadow"])
        self.assertIn("app.service opened /etc/shadow", found[0]["detail"])
        self.assertEqual(found[0]["target"]["pid"], 4242)
        self.assertEqual(found[0]["target"]["start"], 7)
        self.assertEqual(self.r.classify(found[0])["tier"], 1)
        from arx import config
        config.write_json(self.p._state_path(), {"subjects": s})
        self.assertTrue(self.p.accept_read("system.slice/app.service|/etc/shadow"))
        self.assertTrue(self.p.accept_library("system.slice/app.service|LD_PRELOAD=/opt/x.so"))
        st = self.p.load()["subjects"]["system.slice/app.service"]
        self.assertIn("/etc/shadow", st["reads"])
        self.assertIn("/opt/x.so", st["preload"])


class BehaviorWatchTests(unittest.TestCase):
    """F18.1: lo que un servicio hace normalmente, aprendido en el kernel; lo demás se corta."""

    SEEN = ("table inet arx {\n\tset seen4 {\n\t\ttypeof socket cgroupv2 level 2 . meta l4proto . ip daddr . th dport\n"
            "\t\telements = { \"system.slice/app.service\" . tcp . 104.20.23.154 . 443 timeout 1d expires 23h,\n"
            "\t\t\t     \"system.slice/app.service\" . tcp . 104.20.23.9 . 443 timeout 1d expires 23h,\n"
            "\t\t\t     5092 . udp . 10.1.2.3 . 53 timeout 1d expires 2h }\n\t}\n}\n")

    def setUp(self):
        _isolate(self)
        from arx import i18n
        from arx.modules import profile, response
        self.p, self.r = profile, response
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        self.sets = {}
        self.pinned = []
        self.now = datetime(2026, 11, 6, tzinfo=timezone.utc)
        for obj, name, value in [
                (response, "_is_linux_root", lambda: True), (response, "_nft_available", lambda: True),
                (profile, "setup", lambda: True), (profile, "_package_version", lambda unit: ("pkg", "1.0")),
                (profile, "running_services", lambda: ["system.slice/app.service", "system.slice/sshd.service"]),
                (profile, "_nft_out", lambda *a: self.sets.get(a[-1], "")),
                (profile, "_nft", lambda *a: True), (profile, "_cleanup_dead", lambda: None),
                (profile, "_pin", lambda path, s: self.pinned.append(path) or True),
                (profile.subprocess, "run", lambda *a, **k: None)]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        from arx.modules import trust
        self.trust = {"trusted": True, "score": 1.0, "reason": "ok"}
        self.trust_of, self.installed, self.libs, self.state_of = {}, {}, {}, {}
        self.investigated = []
        for obj, name, value in [(profile, "_cgroup_exists", lambda path: True),
                                 (profile, "_cgroup_id", lambda path: None),
                                 (profile, "_doc_review_later", lambda path, s, cfg: None),
                                 (profile, "_dns_events", lambda subjects, now, cfg: []),
                                 (profile, "_library_events", lambda subjects, now, cfg: []),
                                 (profile, "_read_events", lambda subjects, now, cfg: []),
                                 (profile, "_installed_versions", lambda: dict(self.installed)),
                                 (profile, "_library_packages", lambda unit, own, installed=None: {
                                     p: v for p, v in self.installed.items() if p in self.libs.get(unit, ())}),
                                 (profile, "_warm_unit_owners", lambda units: None),
                                 (trust, "assess_async", lambda pkg, deep=True, urgent=False: {
                                     "state": self.state_of.get(pkg, "done"), **self.trust_of.get(pkg, self.trust)}),
                                 (profile, "_investigate_later",
                                  lambda pkg, why, cfg, version=None: self.investigated.append(why)),
                                 (profile, "_dpkg_changed", lambda st: True)]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _cfg(self, **kw):
        return {"profile_observe_days": 10, "profile_jitter_days": 0, **kw}

    def test_the_kernel_trail_is_read_and_dead_cgroups_are_recognized(self):
        self.sets["seen4"] = self.SEEN
        self.assertEqual(self.p._elements("seen4"), [
            ("system.slice/app.service", "tcp", "104.20.23.154", 443),
            ("system.slice/app.service", "tcp", "104.20.23.9", 443), ("5092", "udp", "10.1.2.3", 53)])

    def test_neighbouring_addresses_of_a_provider_are_one_destination(self):
        self.assertEqual(self.p._net_of("104.20.23.154"), "104.20.23.0/24")
        self.assertEqual(self.p._net_of("2606:4700::6810:84e5"), "2606:4700::/48")

    def test_each_service_gets_its_own_unpredictable_window(self):
        a = self.p._new_subject("system.slice/a.service", self.now, {})
        b = self.p._new_subject("system.slice/b.service", self.now, {})
        span = lambda s: self.p._parse(s["observe_until"]) - self.now
        self.assertGreaterEqual(span(a), timedelta(days=self.p.OBSERVE_DAYS))
        self.assertLessEqual(span(a), timedelta(days=self.p.OBSERVE_DAYS + self.p.JITTER_DAYS))
        self.assertNotEqual(a["observe_until"], b["observe_until"])
        again = self.p._new_subject("system.slice/a.service", self.now, {})
        self.assertEqual(again["observe_until"], a["observe_until"])  # borrar el estado no vuelve a sortearla
        seed = self.p.config.state_dir() / "profile.seed"
        self.assertEqual(oct(os.stat(seed).st_mode & 0o777), "0o600")
        os.unlink(seed)  # otro host, otra ventana
        self.assertNotEqual(self.p._new_subject("system.slice/a.service", self.now, {})["observe_until"],
                            a["observe_until"])

    def test_each_extension_grows_with_the_doubts(self):
        with mock.patch.object(self.p._rng, "uniform", lambda a, b: 10.0):
            s = {"unit": "a.service", "status": "observing", "dest": {}, "extensions": [], "package": None,
                 "first_seen": "2026-09-01T00:00:00+00:00", "observe_until": "2026-11-01T00:00:00+00:00",
                 "intel": ["203.0.113.9"]}
            from arx import config
            config.write_json(self.p._state_path(), {"subjects": {"system.slice/a.service": s}})
            with mock.patch.object(self.p, "running_services", lambda: []), \
                    mock.patch.object(self.p, "_extension_reasons", lambda s, path, now, intel: ["x", "y"]):
                self.p.sweep(cfg=self._cfg(), now=self.now)
                first = self.p._parse(self.p.load()["subjects"]["system.slice/a.service"]["observe_until"])
                self.assertEqual(first - self.now, timedelta(days=15))  # dos motivos: ×1,5
                self.p.sweep(cfg=self._cfg(), now=first)
                second = self.p._parse(self.p.load()["subjects"]["system.slice/a.service"]["observe_until"])
                self.assertEqual(second - first, timedelta(days=20))  # y uno ya hecho: ×2

    def _sweep(self, days, enforce=False):
        return self.p.sweep(enforce=enforce, cfg=self._cfg(), now=self.now + timedelta(days=days))

    def test_what_it_starts_is_learned_in_the_same_observation(self):
        """Lab: al pasar a vigilado no se abre otra ventana para los hijos (ahí se aprendía lo nuevo)."""
        self._sweep(0)
        self._sweep(11)
        s = self.p.load()["subjects"]["system.slice/app.service"]
        self.assertEqual(s["status"], "watching")
        self.assertEqual(self.p._exec_phase(s, self.now + timedelta(days=11, seconds=1), {}), "watch")

    def test_it_learns_then_watches_and_a_service_that_never_went_out_cannot(self):
        self._sweep(0)
        self.sets["seen4"] = self.SEEN
        self._sweep(1)
        self.sets["seen4"] = ""
        self._sweep(11, enforce=True)
        subjects = self.p.load()["subjects"]
        self.assertEqual(subjects["system.slice/app.service"]["mode"], "fixed")
        self.assertEqual(subjects["system.slice/sshd.service"]["mode"], "none")
        self.assertEqual(sorted(self.pinned), ["system.slice/app.service", "system.slice/sshd.service"])
        text = self.p.nft_text("system.slice/sshd.service", subjects["system.slice/sshd.service"])
        self.assertEqual(text, 'add element inet arx watched2 { "system.slice/sshd.service" }\n')
        self.assertIn('"system.slice/app.service" . tcp . 104.20.23.0/24 . 443',
                      self.p.nft_text("system.slice/app.service", subjects["system.slice/app.service"]))

    def test_doubts_extend_the_observation(self):
        self._sweep(0)
        self.sets["seen4"] = self.SEEN
        self._sweep(9.5)  # destino nuevo en el último tramo: aún cambia
        found = self._sweep(11)
        s = self.p.load()["subjects"]["system.slice/app.service"]
        self.assertEqual(s["status"], "observing")
        self.assertIn("still changing", s["extensions"][0]["why"][0])
        self.assertTrue(any(f["kind"] == "profile_extended" for f in found))

    def test_an_update_during_the_observation_extends_it(self):
        self._sweep(0)
        with mock.patch.object(self.p, "_package_version", lambda unit: ("pkg", "2.0")):
            self._sweep(11)
        s = self.p.load()["subjects"]["system.slice/sshd.service"]
        self.assertEqual(s["status"], "observing")
        self.assertIn("1.0 → 2.0", s["extensions"][0]["why"][0])

    def test_a_trusted_update_is_investigated_and_left_alone(self):
        self._sweep(0)
        self._sweep(11, enforce=True)
        with mock.patch.object(self.p, "_package_version", lambda unit: ("pkg", "2.0")):
            found = self._sweep(12, enforce=True)
        self.assertEqual([f for f in found if f["kind"] == "executables"], [])
        self.assertTrue(any("1.0 to 2.0" in w for w in self.investigated))

    def test_an_untrusted_update_is_confined_and_reported(self):
        """El momento del ataque: una versión firmada con código malicioso llega como actualización."""
        self._sweep(0)
        self._sweep(11, enforce=True)
        self.trust = {"trusted": False, "score": 0.0, "reason": "trust 0.00 of 0.98: install scripts touch SSH keys"}
        with mock.patch.object(self.p, "_package_version", lambda unit: ("pkg", "2.0")):
            found = [f for f in self._sweep(12, enforce=True) if f["kind"] == "untrusted_update"]
        self.assertEqual(len(found), 2)  # app y sshd, los dos servicios de este paquete simulado
        self.assertIn("cannot be trusted", found[0]["detail"])
        # a la unidad, no a un ejecutable: su proceso principal puede ser un `sh` que comparten todos
        self.assertEqual(found[0]["target"], {"unit": "app.service", "cgroup": "system.slice/app.service"})
        self.assertEqual(found[0]["item"], "pkg=2.0")
        self.assertTrue(found[0]["fp_key"].endswith("|verdict"))
        self.assertEqual(found[0]["sev"], "high")  # sin una prueba que falle: alto
        self.trust = {"trusted": False, "score": 0.0, "reason": "x",
                      "checks": [{"name": "install_scripts", "result": "fail"}]}
        with mock.patch.object(self.p, "_package_version", lambda unit: ("pkg", "2.1")):
            sure = [f for f in self._sweep(12.5, enforce=True) if f["kind"] == "untrusted_update"]
        self.assertEqual(sure[0]["sev"], "crit")  # con una que falla: crítico, con su reserva en el freno
        self.assertEqual(self.r.classify(found[0])["tier"], 1)

    def test_while_its_trust_is_checked_the_service_has_no_outbound_network(self):
        """A#2: las pruebas lentas van en un hilo; mientras, confinamiento preventivo (solo salida)."""
        version = {"app.service": "1.0"}
        own = lambda unit: ("app-pkg", version["app.service"]) if unit == "app.service" else ("ssh-pkg", "1.0")  # noqa: E731
        with mock.patch.object(self.p, "_package_version", own):
            self._sweep(0)
            self._sweep(11, enforce=True)
            self.state_of["app-pkg"] = "pending"
            version["app.service"] = "2.0"
            found = [f for f in self._sweep(12, enforce=True) if f["kind"] == "untrusted_update"]
            self.assertEqual(len(found), 1)
            self.assertIn("no outbound network while its trust is checked", found[0]["detail"])
            self.assertEqual(found[0]["fp_key"], "untrusted_update|system.slice/app.service|app-pkg=2.0")
            self.assertEqual(self.r.classify(found[0])["tier"], 1)  # el corte va igual...
            self.assertEqual(found[0]["sev"], "med")  # ...pero el aviso es medio: lo alto es un veredicto que falla
            self.assertEqual(self._sweep(12.001, enforce=True), [])  # una vez
            del self.state_of["app-pkg"]  # llegó el veredicto: de fiar
            released = []
            with mock.patch.object(self.r, "forget", lambda fp: released.append(fp) or {"fp": fp}):
                self.assertEqual(self._sweep(12.002, enforce=True), [])
        self.assertEqual(released, [self.r.fingerprint({"fp_key": "untrusted_update|system.slice/app.service|app-pkg=2.0"})])
        self.assertEqual(self.p.load()["subjects"]["system.slice/app.service"]["held"], {})

    def _many(self):
        units = [f"s{i}.service" for i in range(5)]
        self.installed = {"libc6": "2.39-1", "libfoo1": "1.0"}
        self.libs = {u: ("libc6",) for u in units}
        self.libs["s0.service"] = ("libc6", "libfoo1")
        return units

    def test_a_library_many_services_load_is_never_cut_while_it_is_checked(self):
        """A#5: libc6 o libssl rutinarios no pueden dejar sin red a medio host mientras se prueban."""
        units = self._many()
        with mock.patch.object(self.p, "running_services", lambda: [f"system.slice/{u}" for u in units]):
            self._sweep(0, enforce=True)
            self._sweep(11, enforce=True)
            self.installed.update(libc6="2.39-2", libfoo1="1.1")
            self.state_of.update(libc6="pending", libfoo1="pending")
            found = self._sweep(12, enforce=True)
        kinds = sorted((f["kind"], f.get("target", {}).get("unit", "")) for f in found)
        self.assertEqual(kinds, [("untrusted_update", "s0.service"), ("update_check", "")])  # libfoo1: solo s0
        check = next(f for f in found if f["kind"] == "update_check")
        self.assertIn("libc6 2.39-2 was just updated and 5 services load it", check["detail"])
        self.assertEqual(self.r.classify(check)["tier"], 0)

    def test_a_wide_update_without_a_verdict_alerts_and_with_an_untrusted_one_is_cut(self):
        units = self._many()
        with mock.patch.object(self.p, "running_services", lambda: [f"system.slice/{u}" for u in units]):
            self._sweep(0, enforce=True)
            self._sweep(11, enforce=True)
            self.installed["libc6"] = "2.39-2"
            self.state_of["libc6"] = "timeout"
            self.trust_of["libc6"] = {"trusted": False, "score": 0.0, "reason": "did not finish"}
            found = self._sweep(12, enforce=True)
            self.assertEqual([(f["kind"], f["sev"]) for f in found], [("update_check", "crit")])  # sin corte
            self.state_of["libc6"] = "done"
            self.trust_of["libc6"] = {"trusted": False, "score": 0.0, "reason": "differs from the official package"}
            cut = [f for f in self._sweep(12.01, enforce=True) if f["kind"] == "untrusted_update"]
        self.assertEqual(len(cut), 5)  # con veredicto de no fiable, sí: a todos los que la cargan

    def test_without_enforce_nothing_is_held_and_critical_or_updater_services_only_alert(self):
        self._sweep(0)
        self._sweep(11)
        self.state_of["pkg"] = "pending"
        with mock.patch.object(self.p, "_package_version", lambda unit: ("pkg", "2.0")):
            self.assertEqual([f for f in self._sweep(12) if f["kind"] == "untrusted_update"], [])
            self.state_of["pkg"] = "done"
            self.trust = {"trusted": False, "score": 0.0, "reason": "trust 0.00 of 0.98: x"}
            found = {f["target"]["unit"]: f for f in self._sweep(12.01, enforce=True) if f["kind"] == "untrusted_update"}
        self.assertIsNone(self.r.protected_reason(found["app.service"], {}))
        self.assertIsNone(self.r.protected_reason(found["sshd.service"], {}))  # A#1: sin salida, con excepciones
        self.assertTrue(self.p._critical("sshd.service"))  # pero nunca un corte preventivo (A#5)
        self.assertTrue(self.p._alert_only("unattended-upgrades.service"))
        self.assertTrue(self.p._alert_only("dbus.service"))

    def test_an_untrusted_update_of_a_library_the_service_loads_counts_too(self):
        """xz: sshd no cambió; cambió liblzma, que sshd cargaba. Se confina a quien la carga."""
        self.installed = {"liblzma5": "5.4.5-1", "libc6": "2.39-1"}
        self.libs = {"app.service": ("liblzma5", "libc6")}
        self._sweep(0, enforce=True)
        self._sweep(11, enforce=True)
        self.assertEqual(self.p.load()["subjects"]["system.slice/app.service"]["libs"],
                         {"liblzma5": "5.4.5-1", "libc6": "2.39-1"})
        with mock.patch.object(self.p, "_dpkg_changed", lambda st: False):  # un host tranquilo también aprende
            self.installed["libzstd1"] = "1.5.5"
            self.libs["sshd.service"] = ("libzstd1",)
            self._sweep(11.5, enforce=True)
        self.assertEqual(self.p.load()["subjects"]["system.slice/sshd.service"]["libs"], {"libzstd1": "1.5.5"})
        self.installed["liblzma5"] = "5.6.1-1"
        self.libs["app.service"] = ("libc6",)  # la vieja liblzma ya sale como «(deleted)»: no se olvida
        self.trust_of["liblzma5"] = {"trusted": False, "score": 0.24, "reason": "trust 0.24 of 0.98: model concern",
                                     "facts": {"version": "5.6.1-1"}}
        found = [f for f in self._sweep(12, enforce=True) if f["kind"] == "untrusted_update"]
        self.assertEqual(len(found), 1)
        self.assertIn("app.service loads liblzma5 5.6.1-1, just updated", found[0]["detail"])
        self.assertEqual(found[0]["item"], "liblzma5=5.6.1-1")
        self.assertTrue(any("liblzma5" in w for w in self.investigated))
        s = self.p.load()["subjects"]["system.slice/app.service"]
        self.assertEqual(s["updates"][-1]["lib"], "liblzma5")
        self.assertEqual(s["libs"], {"liblzma5": "5.6.1-1", "libc6": "2.39-1"})
        self.assertEqual(self.p._extension_reasons(s, "system.slice/app.service", datetime(2026, 11, 17,
                         tzinfo=timezone.utc), []), [])  # una librería no alarga la observación

    def test_intelligence_hits_extend_it(self):
        from arx.modules import vaccines
        self._sweep(0)
        self.sets["seen4"] = self.SEEN
        with mock.patch.object(vaccines, "_vaccine_for_ip", lambda ip, active: "v1" if ip == "104.20.23.9" else None):
            self._sweep(1)
        self.sets["seen4"] = ""
        self._sweep(11)
        s = self.p.load()["subjects"]["system.slice/app.service"]
        self.assertIn("104.20.23.9", s["extensions"][0]["why"][0])

    def test_a_service_with_very_varied_destinations_is_watched_by_port(self):
        dest = {f"tcp|10.{i}.0.0/24|25": {"first": "2026-11-01T00:00:00+00:00", "n": 1}
                for i in range(self.p.OPEN_DIVERSITY)}
        s = {"dest": dest}
        self.assertEqual(self.p._mode(s), "ports")
        s["mode"] = "ports"
        self.assertEqual(self.p._allowed(s), [("tcp", "0.0.0.0/0", 25)])
        self.assertTrue(self.p._covered(s, "tcp", "198.51.100.7", 25))
        self.assertFalse(self.p._covered(s, "tcp", "198.51.100.7", 4444))

    def test_what_is_cut_is_reported_once_and_can_be_accepted(self):
        self._sweep(0)
        self._sweep(11, enforce=True)
        self.sets["denied4"] = 'elements = { "system.slice/sshd.service" . tcp . 203.0.113.66 . 4444 timeout 1d }'
        found = self._sweep(11.01, enforce=True)
        self.assertEqual([f["kind"] for f in found], ["egress_profile"])
        self.assertIn("sshd.service tried to reach 203.0.113.66:4444/tcp", found[0]["detail"])
        self.assertEqual(self._sweep(11.02, enforce=True), [])  # una vez
        self.assertTrue(self.p.accept(found[0]["item"]))
        s = self.p.load()["subjects"]["system.slice/sshd.service"]
        self.assertTrue(self.p._covered(s, "tcp", "203.0.113.66", 4444))

    def test_a_cut_is_reported_even_if_the_service_restarted_before_the_sweep(self):
        # nft muestra el cgroup como número cuando ya no existe: el corte ocurrió, el aviso no se pierde
        with mock.patch.object(self.p, "_cgroup_id", lambda path: {"system.slice/sshd.service": "777"}.get(path)):
            self._sweep(0)
            self._sweep(11, enforce=True)
        self.sets["denied4"] = ('elements = { 777 . tcp . 203.0.113.66 . 4444 timeout 1d,\n'
                                '\t     5092 . tcp . 203.0.113.67 . 4444 timeout 1d }')
        found = self._sweep(11.01, enforce=True)
        self.assertEqual(len(found), 2)
        self.assertIn("sshd.service tried to reach 203.0.113.66:4444/tcp", found[0]["detail"])
        self.assertEqual(found[0]["item"], "system.slice/sshd.service|tcp|203.0.113.66|4444")
        self.assertIn("a watched service that has restarted since tried to reach 203.0.113.67", found[1]["detail"])
        self.assertEqual(self._sweep(11.02, enforce=True), [])

    def test_the_same_cut_a_day_later_is_news_again(self):
        """B53: la deduplicación de reported no caducaba nunca: la revancha del escenario de exfil
        (mismo servicio, mismo destino, al día siguiente) no generó incidente (prueba real F2)."""
        self._sweep(0)
        self._sweep(11, enforce=True)
        self.sets["denied4"] = 'elements = { "system.slice/sshd.service" . tcp . 203.0.113.66 . 4444 timeout 1d }'
        found = self._sweep(11.01, enforce=True)
        self.assertEqual([f["kind"] for f in found], ["egress_profile"])
        self.assertEqual(self._sweep(11.02, enforce=True), [])  # el mismo día: deduplicado
        found = self._sweep(12.02, enforce=True)  # al día siguiente: vuelve a sonar
        self.assertEqual([f["kind"] for f in found], ["egress_profile"])

    def test_a_reported_entry_is_forgotten_when_its_element_expires(self):
        """La entrada de reported vive lo que vive el elemento en nft: si no, crece sin fin."""
        self._sweep(0)
        self._sweep(11, enforce=True)
        self.sets["denied4"] = 'elements = { "system.slice/sshd.service" . tcp . 203.0.113.66 . 4444 timeout 1d }'
        self._sweep(11.01, enforce=True)
        self.assertEqual(len(self.p.load()["reported"]), 1)
        self.sets["denied4"] = ""  # el elemento expiró en nft
        self.assertEqual(self._sweep(11.02, enforce=True), [])
        self.assertEqual(self.p.load()["reported"], {})

    def test_a_dropin_written_by_an_older_arx_is_rewritten(self):
        """B55: el drop-in con ExecStartPre sin «+» (Arx ≤0.0.8rc2) no elevaba a root y fallaba en
        servicios con User=; el barrido lo reescribe solo al texto actual."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.object(self.p, "SYSTEMD_DIR", d):
            self._sweep(0)
            self._sweep(11, enforce=True)
            self.pinned.clear()
            old = self.p.dropin_text(str(self.p._files_dir() / "sshd.service.nft")).replace(
                "ExecStartPre=-+", "ExecStartPre=-")
            os.makedirs(os.path.join(d, "sshd.service.d"))
            with open(os.path.join(d, "sshd.service.d", self.p.DROPIN), "w", encoding="utf-8") as f:
                f.write(old)
            self._sweep(11.01, enforce=True)
            self.assertIn("system.slice/sshd.service", self.pinned)
            self.pinned.clear()
            with open(os.path.join(d, "sshd.service.d", self.p.DROPIN), "w", encoding="utf-8") as f:
                f.write(self.p.dropin_text(str(self.p._files_dir() / "sshd.service.nft")))
            self._sweep(11.02, enforce=True)
            self.assertEqual(self.pinned, [])  # ya al día: no se toca

    def test_observe_mode_only_says_what_it_would_cut(self):
        self._sweep(0)
        self._sweep(11)
        self.sets["seen4"] = 'elements = { "system.slice/sshd.service" . tcp . 203.0.113.66 . 4444 timeout 1d }'
        found = self._sweep(11 + (self.p.SEEN_EVERY_S + 60) / 86400)  # la siguiente lectura de lo aprendido
        self.assertEqual(len(found), 1)
        self.assertIn("would be cut", found[0]["detail"])
        self.assertEqual(self.pinned, [])

    def test_updaters_are_observed_but_never_cut(self):
        with mock.patch.object(self.p, "running_services", lambda: ["system.slice/apt-daily.service"]):
            self._sweep(0)
            self._sweep(11, enforce=True)
        self.assertEqual(self.pinned, [])

    def test_accepting_from_a_finding_feeds_the_profile(self):
        self._sweep(0)
        self._sweep(11, enforce=True)
        f = self.p._finding_denied("system.slice/sshd.service", "tcp", "203.0.113.66", 4444, True)
        o = self.r.handle(f, enforce=True, cfg={})
        self.assertEqual(o["tier"], 0)
        self.assertIn("Accepted", self.r.accept(o["fp"]))
        self.assertTrue(self.p._covered(self.p.load()["subjects"]["system.slice/sshd.service"],
                                        "tcp", "203.0.113.66", 4444))


if __name__ == "__main__":
    unittest.main()

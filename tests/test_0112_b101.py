"""0.1.2 · B101 y el operador con cuenta: un script recién escrito que ningún paquete instaló, ejecutado por un
servicio, se para; salvo si lo escribió una persona de Arx con la ventana de su cuenta abierta y desde la sesión que la
abrió (opwrites: el gate lee quién lo abre para escribir con la apertura retenida, y guarda el inodo y su contenido al
cerrarlo; el guardián comprueba el mismo inodo con el mismo contenido).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, kinds  # noqa: E402
from arx.modules import execwatch, gate, opwrites, profile, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

OPERATOR, OTHER_SESSION, SERVICE, CHILD = 4242, 5151, 6161, 7070
# Los plazos del gate se miden con el reloj de verdad. Las pruebas de quién escribe les dan margen (en una máquina muy
# cargada, leer el /proc de mentira ya puede pasar de 50 ms); las de los plazos usan los del producto.
OPEN_BUDGET_S = opwrites.OPEN_BUDGET_S
UNHURRIED_S = 30.0


def fake_proc(root: str, pid: int, loginuid, sessionid, cgroup: str | None = None) -> None:
    os.makedirs(os.path.join(root, str(pid)), exist_ok=True)
    for name, v in (("loginuid", loginuid), ("sessionid", sessionid)):
        with open(os.path.join(root, str(pid), name), "w") as f:
            f.write(f"{v}\n")
    if cgroup is not None:
        with open(os.path.join(root, str(pid), "cgroup"), "w") as f:
            f.write(f"0::{cgroup}\n")


class FakeLibc:
    def __init__(self):
        self.calls = []

    def fanotify_mark(self, fd, flags, mask, dirfd, path):
        self.calls.append((flags, mask, dirfd, path))
        return 0

    def removed_inodes(self):
        return [c for c in self.calls if c[0] == opwrites.FAN_MARK_REMOVE and c[3] is None]


class _Tracked(unittest.TestCase):
    """Un gate de mentira: la ventana de la cuenta «ana», abierta desde la sesión 7 de la persona 1000."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = os.path.join(self.tmp, "proc")
        self.now = time.time()
        self.keeper = types.SimpleNamespace(windows=[{"account": "ana", "loginuid": 1000, "ses": 7,
                                                      "since": self.now - 10, "until": self.now + 300}])
        self.libc = FakeLibc()
        self.t = opwrites.Tracker(-1, self.libc, own_pid=1)   # sin cola de verdad
        self.t.keeper = self.keeper
        self.addCleanup(self.t.clear)   # suelta los descriptores de las marcas (lo confirmado sigue marcado)
        fake_proc(self.proc, OPERATOR, 1000, 7)        # la sesión que abrió la ventana
        fake_proc(self.proc, OTHER_SESSION, 1000, 9)   # la misma persona, otra sesión
        fake_proc(self.proc, SERVICE, 4294967295, 4294967295)   # un servicio: sin inicio de sesión
        fake_proc(self.proc, CHILD, 1000, 7)
        self.modes: dict[int, str | None] = {}
        self.writer_open = False          # alguien más lo tiene abierto para escribir (la lease no se concede)
        for obj, name, value in (
                (opwrites, "open_mode", lambda pid, key, proc="/proc": self.modes.get(pid, "replace")),
                (opwrites, "_pidfd", lambda pid: -1),
                (opwrites, "plainly_reading", lambda pid, proc="/proc": self.modes.get(pid, "replace") == "read"),
                (opwrites, "_lease", lambda fd, on: not (on and self.writer_open)),
                (opwrites, "OPEN_BUDGET_S", UNHURRIED_S)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.app = os.path.join(self.tmp, "opt", "app")
        os.makedirs(self.app)
        self.script = os.path.join(self.app, "x.py")
        self.put(self.script, "print('versión 2')\n")

    def put(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def _event(self, fn, pid, path, at=None):
        efd = os.open(path, os.O_RDONLY)
        try:
            fn(efd, pid, self.now if at is None else at, *((self.proc,) if fn == self.t.on_open else ()))
        finally:
            os.close(efd)

    def opens(self, pid, path=None, at=None):
        self._event(self.t.on_open, pid, path or self.script, at)

    def closes(self, pid, path=None, at=None):
        self._event(self.t.on_close, pid, path or self.script, at)

    def deploy(self, pid=OPERATOR, path=None):
        self.opens(pid, path)
        self.closes(pid, path)
        self.t.drained()

    def authored(self, path=None, at=None):
        st = os.stat(path or self.script)
        return self.t.lookup(st.st_dev, st.st_ino, now=self.now if at is None else at)


class TheGateSeesWhoWrites(_Tracked):
    def test_written_from_the_session_that_opened_the_window_counts(self):
        self.deploy()
        rec = self.authored()
        self.assertEqual((rec["account"], rec["loginuid"], rec["ses"]), ("ana", 1000, 7))
        with open(self.script, "rb") as f:
            self.assertEqual(rec["sha256"], hashlib.sha256(f.read()).hexdigest())
        self.assertEqual(rec["size"], os.path.getsize(self.script))
        st = os.stat(self.script)
        self.assertIn((st.st_dev, st.st_ino), self.t.inode_fds)   # confirmado: sigue vigilado mientras cuenta
        self.assertEqual(self.libc.removed_inodes(), [])

    def test_without_a_window_it_does_not(self):
        self.keeper.windows = []
        self.deploy()
        self.assertIsNone(self.authored())
        self.assertEqual(self.t.pending, {})

    def test_another_session_or_a_service_does_not(self):
        self.deploy(OTHER_SESSION)
        self.deploy(SERVICE)
        self.assertIsNone(self.authored())

    def test_an_unset_or_negative_identity_never_matches(self):
        fake_proc(self.proc, 8080, -1, -1)
        self.assertIsNone(opwrites.audit_ids(SERVICE, self.proc))
        self.assertIsNone(opwrites.audit_ids(8080, self.proc))
        self.keeper.windows.append({"account": "x", "loginuid": 4294967295, "ses": 4294967295,
                                    "since": self.now - 10, "until": self.now + 300})
        self.deploy(SERVICE)
        self.assertIsNone(self.authored())

    def test_a_cgroup_moved_into_the_operator_session_is_not_its_identity(self):
        fake_proc(self.proc, 9090, 4294967295, 4294967295, cgroup="/user.slice/user-1000.slice/session-7.scope")
        self.deploy(9090)
        self.assertIsNone(self.authored())

    def test_opened_only_for_reading_or_without_knowing_how_does_not_count(self):
        for mode in ("read", None):
            self.modes[OPERATOR] = mode
            self.deploy()
            self.assertIsNone(self.authored(), mode)

    def test_a_write_by_anyone_else_before_closing_takes_it_back(self):
        self.opens(OPERATOR)
        self.closes(SERVICE)
        self.closes(OPERATOR)
        self.t.drained()
        self.assertIsNone(self.authored())

    def test_with_a_busy_queue_it_counts_after_a_later_read_empties_it(self):
        self.opens(OPERATOR)
        self.closes(OPERATOR)
        t = self.t.candidates[next(iter(self.t.candidates))]["t"]
        self.t.drained(before=t)          # la lectura en curso empezó antes del cierre: aún no
        self.assertIsNone(self.authored())
        self.t.drained(before=t + 0.001)  # una lectura posterior la vació
        self.assertEqual(self.authored()["account"], "ana")

    def test_a_write_closed_right_after_is_seen_before_it_counts(self):
        self.opens(OPERATOR)
        self.closes(OPERATOR)
        self.closes(SERVICE)          # cerrado justo después, aún en la cola cuando se leyó el del operador
        self.t.drained()
        self.assertIsNone(self.authored())

    def test_while_someone_else_holds_it_open_for_writing_it_does_not_count(self):
        self.writer_open = True
        self.deploy()
        self.assertIsNone(self.authored())

    def test_a_reused_pid_does_not_inherit_the_session(self):
        # lo abre el operador y su último cierre lo hace otro proceso (un hijo que heredó el descriptor)
        self.opens(OPERATOR)
        self.closes(CHILD)
        # y un proceso de servicio con el mismo número cierra después un descriptor heredado
        fake_proc(self.proc, OPERATOR, 4294967295, 4294967295)
        self.closes(OPERATOR)
        self.t.drained()
        self.assertIsNone(self.authored())
        # o el operador solo lo leyó: nada queda pendiente a su número
        fake_proc(self.proc, OPERATOR, 1000, 7)
        self.modes[OPERATOR] = "read"
        self.opens(OPERATOR)
        self.assertEqual(self.t.pending, {})
        self.closes(OPERATOR)
        self.t.drained()
        self.assertIsNone(self.authored())

    def test_two_open_descriptions_of_the_same_process_do_not_count(self):
        self.opens(OPERATOR)
        self.opens(OPERATOR)
        self.closes(OPERATOR)
        self.t.drained()
        self.assertIsNone(self.authored())
        self.closes(OPERATOR)
        self.t.drained()
        self.assertIsNone(self.authored())

    def test_the_window_closed_before_the_file_did_not_count(self):
        self.opens(OPERATOR)
        self.keeper.windows[0]["until"] = self.now - 1     # arx protect lock
        self.closes(OPERATOR)
        self.t.drained()
        self.assertIsNone(self.authored())

    def test_an_overflow_forgets_everything(self):
        self.deploy()
        self.opens(OPERATOR, path=self.script)
        self.t.clear()
        self.assertIsNone(self.authored())
        self.assertEqual((self.t.pending, self.t.inode_fds, self.t.candidates), ({}, {}, {}))

    def test_it_lasts_what_recently_written_lasts(self):
        self.deploy()
        self.assertIsNotNone(self.authored(at=self.now + opwrites.KEEP_S - 1))
        self.assertIsNone(self.authored(at=self.now + opwrites.KEEP_S + 1))

    def test_a_temporary_renamed_into_place_by_the_session_counts(self):
        tmp = os.path.join(self.app, ".x.py.Ab12")
        self.put(tmp, "print('versión 3')\n")
        self.deploy(path=tmp)
        os.rename(tmp, self.script)
        self.assertEqual(self.authored()["account"], "ana")

    def test_marks_are_there_only_while_a_window_is_open(self):
        with mock.patch.object(opwrites, "script_dirs", lambda *a, **k: [self.app]):
            self.t.sync(self.now)
            self.assertEqual(self.t.marked, [self.app])
            self.opens(OPERATOR)
            self.assertEqual(len(self.t.pending), 1)
            self.keeper.windows[0]["until"] = self.now - 1
            self.t.sync(self.now)
        self.assertEqual((self.t.marked, self.t.pending, self.t.inode_fds), ([], {}, {}))
        mask = [c[1] for c in self.libc.calls if c[3] == self.app.encode()]
        self.assertEqual(mask, [opwrites.DIR_MASK, opwrites.DIR_MASK])   # puesta y quitada

    def test_a_process_that_is_not_the_session_is_not_read_again_for_a_moment(self):
        calls = []
        real = opwrites.audit_ids
        with mock.patch.object(opwrites, "audit_ids", lambda pid, proc="/proc": calls.append(pid) or real(pid, proc)):
            for _ in range(20):          # un servicio que abre sus ficheros sin parar con la ventana abierta
                self.opens(SERVICE)
            self.assertEqual(calls, [SERVICE])
            self.deploy(OPERATOR)        # lo que sí es la sesión se lee siempre
            self.deploy(OPERATOR)
        self.assertEqual(self.authored()["account"], "ana")
        self.assertEqual(calls.count(OPERATOR), 4)   # dos aperturas: antes y con el pidfd, cada una

    def test_what_is_remembered_never_authorizes_and_a_window_forgets_it(self):
        self.t.not_session[OPERATOR] = time.monotonic()
        self.deploy(OPERATOR)
        self.assertIsNone(self.authored())
        with mock.patch.object(opwrites, "script_dirs", lambda *a, **k: []):
            self.t.sync(self.now)        # una ventana que se abre (o se cierra)
        self.assertEqual(self.t.not_session, {})
        self.deploy(OPERATOR)
        self.assertEqual(self.authored()["account"], "ana")

    def test_holding_an_open_never_goes_past_its_budget(self):
        def slow(pid, key, proc="/proc"):
            time.sleep(OPEN_BUDGET_S * 2)
            return "write"
        with mock.patch.object(opwrites, "OPEN_BUDGET_S", OPEN_BUDGET_S), \
                mock.patch.object(opwrites, "open_mode", slow):
            self.opens(OPERATOR)
        self.assertEqual(self.t.pending, {})


class TheGateAlwaysAnswers(_Tracked):
    def gate(self):
        g = gate.Gate.__new__(gate.Gate)
        g.counts, g.files, g.written = __import__("collections").Counter(), [], types.SimpleNamespace(set=lambda: None)
        g.root, g.sensitive, g.pending_since, g.file_marks = "", set(), 0.0, []
        g.answers = []
        g._respond = lambda efd, allow: g.answers.append(allow)
        return g

    def test_an_opening_is_allowed_even_when_noting_it_fails(self):
        g = self.gate()
        g.authorship = types.SimpleNamespace(active=lambda: True, recent=lambda: True,
                                             on_open=mock.Mock(side_effect=RuntimeError("x")))
        efd = os.open(self.script, os.O_RDONLY)
        try:
            g.handle_file(efd, OPERATOR)
        finally:
            os.close(efd)
        self.assertEqual(g.answers, [True])
        self.assertEqual(g.files, [])   # no es un fichero sensible: no se anota su lectura

    def test_a_sensitive_file_is_still_noted_with_the_marks_in_place(self):
        g = self.gate()
        g.authorship = types.SimpleNamespace(active=lambda: True, recent=lambda: True,
                                             on_open=lambda efd, pid, st=None: None)
        st = os.stat(self.script)
        g.sensitive = {(st.st_dev, st.st_ino)}
        efd = os.open(self.script, os.O_RDONLY)
        with mock.patch.object(gate, "file_identity", lambda pid, root="": {"pid": pid}), \
                mock.patch.object(gate, "_fd_path", lambda fd: self.script):
            try:
                g.handle_file(efd, OPERATOR)
            finally:
                os.close(efd)
        self.assertEqual(g.answers, [True])
        self.assertEqual(g.files[0]["file"], self.script)


class OpenMode(unittest.TestCase):
    """Qué apertura pide el proceso retenido, de /proc/<pid>/task/*/syscall y la ruta que nombra (en su memoria)."""

    CALLS = {257: ("open", 0, 1, 2), 85: ("creat", None, 0, None)}
    ADDR = 0x1000

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = os.path.join(self.tmp, "proc")
        self.rootfs = os.path.join(self.tmp, "rootfs")
        os.makedirs(os.path.join(self.rootfs, "opt", "app"))
        self.script = os.path.join(self.rootfs, "opt", "app", "x.py")
        with open(self.script, "w") as f:
            f.write("x\n")
        st = os.stat(self.script)
        self.key = (st.st_dev, st.st_ino)
        os.makedirs(os.path.join(self.proc, "4242", "task"))
        os.symlink(self.rootfs, os.path.join(self.proc, "4242", "root"))
        os.symlink(os.path.join(self.rootfs, "opt"), os.path.join(self.proc, "4242", "cwd"))

    def thread(self, tid, nr, *args, path="/opt/app/x.py"):
        d = os.path.join(self.proc, "4242", "task", str(tid))
        os.makedirs(d, exist_ok=True)
        regs = list(args) + [0] * (6 - len(args))
        with open(os.path.join(d, "syscall"), "w") as f:
            f.write(" ".join([str(nr)] + [hex(a) for a in regs] + ["0x7ffd0000", "0x7f000000"]) + "\n")
        with open(os.path.join(d, "mem"), "wb") as f:
            f.seek(self.ADDR)
            f.write(path.encode() + b"\0")

    def mode(self):
        return opwrites.open_mode(4242, self.key, self.proc, calls=self.CALLS)

    def test_open_for_writing_with_or_without_emptying_it(self):
        for flags, want in ((0o1, "write"), (0o2, "write"), (0o1101, "replace"), (0o1002, "replace"),
                            (0o2001, "write"), (0o1000, "read")):
            self.thread(4242, 257, 0xFFFFFFFFFFFFFF9C, self.ADDR, flags)
            self.assertEqual(self.mode(), want, oct(flags))

    def test_open_for_reading_is_read(self):
        self.thread(4242, 257, 0xFFFFFFFFFFFFFF9C, self.ADDR, 0o0)
        self.assertEqual(self.mode(), "read")

    def test_creat_replaces_and_a_relative_path_resolves_from_its_cwd(self):
        self.thread(4242, 85, self.ADDR, path="app/x.py")
        self.assertEqual(self.mode(), "replace")

    def test_a_path_that_is_another_file_is_not_known(self):
        other = os.path.join(self.rootfs, "opt", "app", "y.py")
        open(other, "w").close()
        self.thread(4242, 257, 0xFFFFFFFFFFFFFF9C, self.ADDR, 0o1, path="/opt/app/y.py")
        self.assertIsNone(self.mode())

    def test_a_plain_read_is_told_from_the_first_thread_alone(self):
        os.makedirs(os.path.join(self.proc, "4242"), exist_ok=True)
        for flags, expect in ((0o0, True), (0o1, False), (0o1000, False), (0o2, False)):
            with open(os.path.join(self.proc, "4242", "syscall"), "w") as f:
                f.write(f"257 0xffffffffffffff9c 0x1000 {hex(flags)} 0x0 0x0 0x0 0x7ffd0000 0x7f000000\n")
            self.assertEqual(opwrites.plainly_reading(4242, self.proc, calls=self.CALLS), expect, oct(flags))
        with open(os.path.join(self.proc, "4242", "syscall"), "w") as f:
            f.write("running\n")
        self.assertFalse(opwrites.plainly_reading(4242, self.proc, calls=self.CALLS))

    def test_another_call_or_two_threads_opening_it_is_not_known(self):
        self.thread(4242, 0, 3, 0, 0)    # read(2)
        self.assertIsNone(self.mode())
        self.thread(4242, 257, 0xFFFFFFFFFFFFFF9C, self.ADDR, 0o1)
        self.thread(4243, 257, 0xFFFFFFFFFFFFFF9C, self.ADDR, 0o0)
        self.assertIsNone(self.mode())

    def test_an_opener_not_yet_asleep_is_waited_for_a_few_milliseconds(self):
        self.thread(4242, 257, 0xFFFFFFFFFFFFFF9C, self.ADDR, 0o1)
        real, seen = opwrites._syscall, []

        def first_running(path):
            seen.append(path)
            return opwrites.RUNNING if len(seen) == 1 else real(path)
        with mock.patch.object(opwrites, "_syscall", first_running):
            # se vuelve a mirar: con margen, porque en una máquina cargada la primera lectura ya puede pasar de SETTLE_S
            self.assertEqual(opwrites.open_mode(4242, self.key, self.proc, calls=self.CALLS, settle_s=UNHURRIED_S),
                             "write")
        self.assertGreaterEqual(len(seen), 2)
        with mock.patch.object(opwrites, "_syscall", lambda path: opwrites.RUNNING):
            t = time.monotonic()
            self.assertIsNone(self.mode())        # nunca dormido: no se sabe, y no se espera más de unos ms (SETTLE_S)
            self.assertLess(time.monotonic() - t, 0.5)

    def test_a_thread_that_is_not_the_first_one_counts(self):
        self.thread(4242, 7, 0, 0, 0)    # poll(2)
        self.thread(4250, 257, 0xFFFFFFFFFFFFFF9C, self.ADDR, 0o1)
        self.assertEqual(self.mode(), "write")


class ScriptDirs(unittest.TestCase):
    def test_the_directories_named_by_the_units_without_the_system_ones(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        units = os.path.join(tmp, "units")
        os.makedirs(os.path.join(units, "app.service.d"))
        for d in ("opt/app", "opt/tools", "srv/web", "usr/local/bin"):
            os.makedirs(os.path.join(tmp, d))
        with open(os.path.join(units, "app.service"), "w") as f:
            f.write(f"[Service]\nExecStart=/usr/bin/python3 {tmp}/opt/app/x.py --flag\n"
                    f"WorkingDirectory=-{tmp}/srv/web\nExecStartPre=/usr/bin/true\nExecStart=%h/bin/y\n")
        with open(os.path.join(units, "app.service.d", "override.conf"), "w") as f:
            f.write(f"[Service]\nExecStartPre=-{tmp}/opt/tools/prep.sh\n")
        with mock.patch.object(opwrites, "_SYSTEM_TOPS", ("/usr/bin", "/bin")), \
                mock.patch.object(opwrites, "_BUSY", frozenset({"/"})):
            got = opwrites.script_dirs(roots=(units,), always=(f"{tmp}/usr/local/bin",))
        real = os.path.realpath(tmp)
        self.assertEqual(got, [f"{real}/usr/local/bin", f"{real}/opt/app", f"{real}/srv/web", f"{real}/opt/tools"])

    def test_system_and_busy_directories_are_left_out(self):
        for d in ("/usr/bin", "/usr/lib/x", "/etc", "/etc/systemd/system", "/tmp/x", "/var/lib/arx", "/"):
            self.assertTrue(opwrites._system_path(d), d)
        for d in ("/opt/app", "/srv/web", "/usr/local/bin", "/root", "/etc/myapp"):
            self.assertFalse(opwrites._system_path(d), d)


class TheServiceRunsIt(_Tracked):
    """El guardián: el mismo inodo, con el mismo contenido."""

    def setUp(self):
        super().setUp()
        self.asked = []

        def ask(dev, ino):
            self.asked.append((dev, ino))
            return self.t.lookup(dev, ino, now=self.now)

        def content(path):
            with open(path, "rb") as f:
                data = f.read()
            st = os.stat(path)
            return {"st": {"dev": st.st_dev, "ino": st.st_ino}, "hex": hashlib.sha256(data).hexdigest(),
                    "size": len(data)}
        for obj, name, value in ((opwrites, "_ask", ask), (opwrites, "_content", content)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        opwrites.clear()
        self.addCleanup(opwrites.clear)

    def runs(self, path=None, root=""):
        return opwrites.authorized(path or self.script, root=root, now=self.now)

    def test_the_same_file_with_the_same_content_counts(self):
        self.deploy()
        got = self.runs()
        self.assertEqual((got["account"], got["ses"]), ("ana", 7))
        self.assertEqual((got["dev"], got["ino"]), (os.stat(self.script).st_dev, os.stat(self.script).st_ino))

    def test_a_file_renamed_over_it_does_not(self):
        self.deploy()
        theirs = os.path.join(self.app, ".x")
        self.put(theirs, "print('versión 2')\n")      # el mismo texto incluso
        st = os.stat(self.script)
        os.utime(theirs, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.rename(theirs, self.script)
        self.assertIsNone(self.runs())

    def test_the_same_file_changed_with_its_dates_put_back_does_not(self):
        self.deploy()
        st = os.stat(self.script)
        self.put(self.script, "print('versión X')\n")   # mismo tamaño
        os.utime(self.script, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertIsNone(self.runs())
        os.truncate(self.script, 3)
        self.assertIsNone(self.runs())

    def test_another_root_with_the_same_path_does_not(self):
        self.deploy()
        other = os.path.join(self.tmp, "ct")
        rel = os.path.relpath(self.script, "/")
        os.makedirs(os.path.dirname(os.path.join(other, rel)))
        shutil.copy2(self.script, os.path.join(other, rel))
        self.assertIsNone(self.runs("/" + rel, root=other))
        self.assertIsNotNone(self.runs("/" + rel, root=""))

    def test_the_answer_is_kept_only_for_the_same_state_of_the_file(self):
        self.deploy()
        self.assertIsNotNone(self.runs())
        self.assertIsNotNone(self.runs())
        self.assertEqual(len(self.asked), 1)
        self.put(self.script, "print('versión 4, otra')\n")
        self.assertIsNone(self.runs())
        self.assertEqual(len(self.asked), 2)


class TheGateKeepsWhoOpenedIt(unittest.TestCase):
    def keeper(self):
        return types.SimpleNamespace(unlocked_until=0.0, last_window=0.0, sg=None, word=None, events=[],
                                     lock=mock.MagicMock(), windows=[], on_window=mock.Mock())

    def test_an_account_window_records_its_session_and_closing_it_ends_it(self):
        k = self.keeper()
        until = time.time() + 300
        with mock.patch.object(selfprotect, "_session_of", lambda pid, pidfd=None: (1000, 7)), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}):
            r = selfprotect.Keeper._unlock_until(k, until, 4242, "unlock", account="ana")
            self.assertTrue(r["session"])
            self.assertEqual(len(k.windows), 1)
            w = k.windows[0]
            self.assertEqual((w["account"], w["loginuid"], w["ses"], w["until"]), ("ana", 1000, 7, until))
            selfprotect.Keeper._unlock_until(k, 0.0, 4242, "lock")
            self.assertLessEqual(k.windows[0]["until"], time.time())   # cerrada ahora
            r = selfprotect.Keeper._unlock_until(k, until, 4242, "unlock")   # la palabra, sin cuenta: no se anota
            self.assertFalse(r["session"])
            self.assertEqual(len(k.windows), 1)
        with mock.patch.object(selfprotect, "_session_of", lambda pid, pidfd=None: None), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}):
            r = selfprotect.Keeper._unlock_until(k, until, 4242, "unlock", account="ana")   # sin sesión de inicio
            self.assertFalse(r["session"])
            self.assertEqual(len(k.windows), 1)
        self.assertEqual(k.on_window.call_count, 4)   # el gate marca antes de contestar, cada vez
        self.assertLessEqual(len(k.windows), selfprotect.WINDOWS_KEPT)

    def test_the_session_of_who_asks_is_read_only_if_it_is_still_that_process(self):
        with mock.patch.object(opwrites, "audit_ids", lambda pid, proc="/proc": (1000, 7)), \
                mock.patch.object(opwrites, "_pidfd", lambda pid: 5), \
                mock.patch.object(opwrites, "_still_there", lambda fd: False):
            self.assertIsNone(selfprotect._session_of(4242))
        with mock.patch.object(opwrites, "audit_ids", lambda pid, proc="/proc": (1000, 7)), \
                mock.patch.object(opwrites, "_pidfd", lambda pid: 5), \
                mock.patch.object(opwrites, "_still_there", lambda fd: True):
            self.assertEqual(selfprotect._session_of(4242), (1000, 7))


class TheGateAnswersByInode(_Gate):
    def test_only_the_guardian_asks_and_status_does_not_carry_windows(self):
        self.start()
        self.k.authored = lambda dev, ino: {"account": "ana", "dev": dev} if (dev, ino) == (1, 2) else None
        with self.as_guardian():
            self.assertEqual(self.ask({"op": "authored", "dev": 1, "ino": 2})["authored"]["account"], "ana")
            self.assertIsNone(self.ask({"op": "authored", "dev": 1, "ino": 3})["authored"])
        self.assertNotIn("authored", self.ask({"op": "authored", "dev": 1, "ino": 2}))   # otro proceso: el estado
        self.k.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "since": 0, "until": 2e9}] * 16
        self.assertNotIn("windows", self.ask({"op": "status"}))

    def test_unlocking_with_an_account_says_whether_it_took_the_session(self):
        self.start()
        for ident in ((1000, 7), None):
            with mock.patch.object(selfprotect, "_session_of", lambda pid, pidfd=None, ident=ident: ident):
                creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
                r = self.ask({"op": "unlock", **creds.gate})
            self.assertTrue(r["ok"])
            self.assertEqual(r["session"], ident is not None)


class TheUnlockLine(unittest.TestCase):
    def run_unlock(self, session):
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: types.SimpleNamespace(gate={})), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"ok": True, "session": session}), \
                mock.patch.object(selfprotect, "gate_without_accounts", lambda: False), \
                mock.patch.object(selfprotect, "remove_dropin", lambda: None), \
                mock.patch.object(selfprotect, "gate_tainted", lambda: False), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                contextlib.redirect_stdout(out):
            rc = selfprotect.run(types.SimpleNamespace(protect_cmd="unlock", minutes=5))
        self.assertEqual(rc, 0)
        return out.getvalue()

    def test_it_tells_about_deployments_only_when_the_gate_took_the_session(self):
        self.assertIn("cuentan como tuyos", self.run_unlock(True))
        self.assertNotIn("cuentan como tuyos", self.run_unlock(False))


class TheScriptRuns(unittest.TestCase):
    """execwatch.writable_script: lo recién escrito sin paquete se para, salvo lo que escribió el operador."""

    def ev(self):
        return {"pid": 4242, "ppid": 1, "exe": "/usr/bin/python3.12", "argv": ["/usr/bin/python3", "/opt/app/x.py"],
                "unit": "system.slice/app.service"}

    def run_with(self, authorized):
        from arx.modules import fsworker
        with mock.patch.object(execwatch, "fresh_unowned_script", lambda path, root="": 120), \
                mock.patch.object(execwatch, "_in_writable_zone", lambda p: False), \
                mock.patch.object(fsworker, "realpath", lambda p: p), \
                mock.patch.object(execwatch, "script_root", lambda pid, start=None: "/"), \
                mock.patch.object(opwrites, "authorized", authorized):
            ev = self.ev()
            return execwatch.writable_script(ev), ev

    def test_written_by_the_operator_with_the_window_it_is_not_stopped(self):
        rec = {"at": 1.0, "account": "ana", "loginuid": 1000, "ses": 7, "dev": 1, "ino": 2, "since": 0.5}
        got, ev = self.run_with(lambda path, root="", now=None: rec if path == "/opt/app/x.py" else None)
        self.assertIsNone(got)
        self.assertEqual(ev["script_authorized"]["account"], "ana")
        self.assertNotIn("script_fresh", ev)

    def test_without_the_window_it_is_stopped_as_before(self):
        got, ev = self.run_with(lambda path, root="", now=None: None)
        self.assertEqual(got, "/opt/app/x.py")
        self.assertEqual(ev["script_fresh"], 120)
        self.assertNotIn("script_authorized", ev)

    def test_the_incident_says_how_to_authorize_it(self):
        ev = {**self.ev(), "start": 1, "script": "/opt/app/x.py", "script_fresh": 120}
        f = profile._exec_finding(ev, "tmp_script")
        self.assertEqual((f["kind"], f["sev"]), ("unexpected_exec", "high"))
        self.assertIn("arx accept", f["detail"])
        self.assertIn("arx protect unlock", f["detail"])

    def test_what_is_allowed_is_logged_once_per_service_file_and_window(self):
        from arx.modules import response
        seen = []
        profile._authorized_noted.clear()
        self.addCleanup(profile._authorized_noted.clear)
        a = {"account": "ana", "loginuid": 1000, "ses": 7, "script": "/opt/app/x.py", "age": 120, "dev": 1, "ino": 2,
             "since": 10.0}
        with mock.patch.object(response, "record", seen.append):
            for _ in range(50):   # un CGI que lo ejecuta en bucle
                profile._note_authorized_script({**self.ev(), "script_authorized": dict(a)})
            profile._note_authorized_script({**self.ev(), "script_authorized": {**a, "since": 20.0}})   # otra ventana
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0]["kind"], "script_authorized")
        self.assertTrue(kinds.known("script_authorized"))
        self.assertIn("ana", seen[0]["detail"])
        self.assertEqual(seen[0]["target"]["session"], 7)


@unittest.skipUnless(sys.platform.startswith("linux"), "las leases son del kernel Linux")
class TheLeaseOfTheKernel(unittest.TestCase):
    def test_it_is_granted_only_while_nobody_holds_the_file_open_for_writing(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "x.sh")
        with open(path, "w") as f:
            f.write("echo hola\n")
        efd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, efd)
        with open(path, "a"):
            self.assertIsNone(opwrites._snapshot(efd, os.path.getsize(path)))
        got = opwrites._snapshot(efd, os.path.getsize(path))
        self.assertEqual(got, (hashlib.sha256(b"echo hola\n").hexdigest(), 10))


if __name__ == "__main__":
    unittest.main()

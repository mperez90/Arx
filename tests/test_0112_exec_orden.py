"""0.1.2 · Un programa que da poderes los da en su exec: el conector lo comprueba por el orden de los avisos del núcleo."""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import cnsilence, fusefence, privcontent, privwatch  # noqa: E402
from test_0112_cob_kernel import FakeProc, cn_msg  # noqa: E402

MS = 1_000_000
ME = 1000


def auxv(uid, euid, gid=ME, egid=ME, secure=1, form="=QQ", head=((33, 0x7FFF0000),)):
    pairs = [*head, (6, 4096), (privwatch.AT_UID, uid), (privwatch.AT_EUID, euid), (privwatch.AT_GID, gid),
             (privwatch.AT_EGID, egid), (privwatch.AT_SECURE, secure), (0, 0)]
    return b"".join(struct.pack(form, k, v) for k, v in pairs)


class Base(unittest.TestCase):
    def setUp(self):
        privwatch.reset()
        privcontent.reset()
        self.addCleanup(privcontent.reset)
        self.addCleanup(privwatch.reset)
        self.p = FakeProc()
        self.addCleanup(self.p.close)
        privwatch._state.update(proc=self.p.root, since=100)
        privwatch.set_admins({0}, nonadmins={ME})
        self.su, self.bash, self.tool = (os.path.join(self.p.root, n) for n in ("su", "bash", "tool"))
        for path, mode in ((self.su, 0o4755), (self.bash, 0o755), (self.tool, 0o755)):
            open(path, "w").close()
            os.chmod(path, mode)
        self.gives = {self.su: "suid"}
        self.content = []
        for name, new in (("_own", lambda pid: False), ("_name", lambda uid: {ME: "test"}.get(uid)),
                          ("sensitive_gids", lambda: {42: "shadow"}),
                          ("file_reason", lambda pid, exe, want=None, proc=None: self.gives.get(exe)),
                          ("_check_content", lambda *a: self.content.append(a[0]))):
            m = mock.patch.object(privwatch, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.p.add(1, 0, 1, uids=(0,) * 4, exe="/usr/lib/systemd/systemd", cgroup="init.scope")
        self.p.add(200, 1, 150, uids=(ME,) * 4, exe=self.bash, loginuid=ME)
        self.runs(300, self.bash)
        privwatch.snapshot(self.p.root)

    def runs(self, pid, exe, uids=(ME,) * 4, gids=(ME,) * 4, aux=None, birth=500, **kw):
        d = self.p.add(pid, 200, birth, uids=uids, gids=gids, exe=exe, loginuid=ME, **kw)
        if aux is not None:
            with open(os.path.join(d, "auxv"), "wb") as f:
                f.write(aux)
        return d

    def uid(self, pid=300, real=ME, eff=0, ts=1000 * MS, **kw):
        """El programa que da poderes está cargado, y llega el aviso de sus credenciales."""
        return privwatch.on_uid(pid, real, eff, ts, **kw)

    def fresh(self, pid=300):
        """Como si ese proceso no hubiera hecho nada aún."""
        for d in (privwatch._why, privwatch._await, privwatch._plain, privwatch._marked, privwatch._ahead):
            d.clear()
        privwatch._creds[pid] = (ME,) * 4
        privwatch.take()

    def why(self, pid=300):
        return (privwatch.justification(pid) or {}).get("why")


class InItsExec(Base):
    def test_the_change_and_then_the_end_of_the_exec(self):
        self.runs(300, self.su, uids=(ME, 0, 0, 0))
        self.assertIsNone(self.uid())
        self.assertIsNone(self.why())                    # falta que lo confirme el aviso siguiente
        self.assertEqual(privwatch.status()["in_exec"], 1)
        self.assertEqual(self.content, [300])            # su contenido se comprueba ya, sin esperar
        privwatch.on_exec(300)
        self.assertEqual(self.why(), "suid")
        self.assertEqual(privwatch.status()["in_exec"], 0)
        self.assertEqual(privwatch.take(), [])
        self.runs(300, self.su, uids=(0,) * 4)           # y lo que haga después es suyo
        self.assertIsNone(self.uid(real=0))
        self.assertEqual(privwatch.take(), [])

    def test_a_program_that_also_gives_a_group(self):
        self.runs(300, self.su, uids=(ME, 0, 0, 0), gids=(ME, 42, 42, 42))
        self.assertIsNone(self.uid())
        self.assertIsNone(privwatch.on_gid(300, ME, 42, 1000 * MS))
        privwatch.on_exec(300)
        self.assertEqual((self.why(), privwatch.take()), ("suid", []))

    def test_a_program_that_gives_only_a_group(self):
        self.gives[self.su] = "sgid"
        self.runs(300, self.su, gids=(ME, 42, 42, 42))
        self.assertIsNone(privwatch.on_gid(300, ME, 42, 1000 * MS))
        self.assertEqual(privwatch.status()["in_exec"], 1)
        privwatch.on_exec(300)
        self.assertEqual((self.why(), privwatch.take()), ("sgid", []))

    def test_through_the_connector(self):
        self.runs(300, self.su, uids=(ME, 0, 0, 0))
        privwatch.feed(cn_msg(privwatch.PROC_EVENT_UID, 300, 300, ME, 0, ts=1000 * MS)
                       + cn_msg(privwatch.PROC_EVENT_EXEC, 300, 300, 0, 0, ts=1001 * MS))
        self.assertEqual((self.why(), privwatch.take()), ("suid", []))

    def test_anything_else_before_the_end_is_not_an_exec(self):
        """Dentro de un exec no hay otro cambio, ni un segundo grupo, ni se lanza a nadie."""
        for i, step in enumerate((
                lambda p: privwatch.on_uid(p, 0, 0, 1001 * MS),
                lambda p: privwatch.on_uid(p, ME, ME, 1001 * MS),
                lambda p: (privwatch.on_gid(p, ME, 42, 1001 * MS), privwatch.on_gid(p, 0, 0, 1001 * MS)),
                lambda p: privwatch.on_fork(p, 9000 + p))):
            pid = 310 + i
            with self.subTest(i):
                self.runs(pid, self.bash)
                privwatch.on_fork(200, pid)
                self.runs(pid, self.su, uids=(ME, 0, 0, 0))
                self.assertIsNone(self.uid(pid))
                step(pid)
                f, = privwatch.take()
                self.assertEqual((f["kind"], f["sev"], f["target"]["pid"]), ("uid_elevation", "crit", pid))
                self.assertEqual((f["target"]["user"], f["target"]["exe"]), ("test", self.su))
                self.assertEqual(self.why(pid), "none")
                self.assertNotIn(pid, privwatch._await)
                privwatch.on_exec(pid)                  # el exec que haga después no lo borra
                self.assertEqual(self.why(pid), "none")

    def test_two_groups_are_not_an_exec(self):
        self.gives[self.su] = "sgid"
        self.runs(300, self.su, gids=(ME, 42, 42, 42))
        self.assertIsNone(privwatch.on_gid(300, ME, 42, 1000 * MS))
        self.runs(300, self.su, gids=(42, 42, 42, 42))
        self.assertEqual(privwatch.on_gid(300, 42, 42, 1001 * MS)["kind"], "gid_elevation")

    def test_a_group_and_then_a_user_is_not_an_exec(self):
        self.gives[self.su] = "sgid"
        self.runs(300, self.su, gids=(ME, 42, 42, 42))
        self.assertIsNone(privwatch.on_gid(300, ME, 42, 1000 * MS))
        self.runs(300, self.su, uids=(ME, 0, 0, 0), gids=(ME, 42, 42, 42))
        self.assertEqual(privwatch.on_uid(300, ME, 0, 1001 * MS)["kind"], "gid_elevation")

    def test_it_is_stopped_when_enforcing(self):
        self.runs(300, self.su, uids=(ME, 0, 0, 0))
        self.assertIsNone(self.uid(enforce=lambda: True))
        with mock.patch("arx.modules.procsig.send", return_value=True) as send, \
                mock.patch.object(privwatch, "_contain_later", privwatch._push):
            privwatch.feed(cn_msg(privwatch.PROC_EVENT_UID, 300, 300, 0, 0, ts=1001 * MS), enforce=lambda: True)
            for _ in range(200):
                got = privwatch.take()
                if got:
                    break
                time.sleep(0.01)
        self.assertEqual((send.call_args.args[0], send.call_args.kwargs), (300, {"birth": 500}))
        self.assertTrue(got[0]["target"]["stopped"])

    def test_the_shape_of_an_exec(self):
        """Lo hace el hilo que lidera, y el usuario real no cambia."""
        for real, tid in ((0, 300), (ME, 301)):
            with self.subTest(real=real, tid=tid):
                privwatch._creds[300] = (ME,) * 4
                self.runs(300, self.su, uids=(real, 0, 0, 0))
                self.assertEqual(self.uid(real=real, tid=tid)["kind"], "uid_elevation")
                self.assertNotIn(300, privwatch._await)


class ReadLate(Base):
    """El aviso de que un proceso deja de ser root se lee cuando el núcleo ya va por delante."""
    ROOT = (0,) * 4

    def dropped(self, now, exe=None, tid=None):
        """Su padre es root; el aviso dice ME, y en /proc ya se lee `now`."""
        self.runs(300, exe or self.bash, uids=now)
        privwatch._creds[300] = self.ROOT
        self.assertIsNone(privwatch.on_uid(300, ME, ME, 999 * MS, tid=tid))
        self.assertEqual(privwatch.take(), [])

    def test_and_runs_a_program_that_gives_root(self):
        self.dropped((ME, 0, 0, 0), self.su)
        self.assertIsNone(self.uid())
        self.assertEqual((self.why(), self.content), (None, [300]))
        privwatch.on_exec(300)
        self.assertEqual((self.why(), privwatch.take()), ("suid", []))

    def test_and_runs_another_program_first(self):
        """Un exec no conserva un 0 que ni el real ni el efectivo tenían: el que venga después es nuevo, también si al
        terminar el exec ya se lee."""
        for new, then in (((0, 0), None), ((ME, 0), None), ((0, 0), (ME,) * 4), ((ME, 0), (ME,) * 4)):
            with self.subTest(new=new, then=then):
                self.fresh()
                read = self.ROOT if new[0] == 0 else (ME, 0, 0, 0)
                self.dropped(read)
                self.runs(300, self.bash, uids=then or read)
                privwatch.on_exec(300)
                self.assertEqual(privwatch._creds[300], then or read)
                self.runs(300, self.bash, uids=read)
                self.assertIsNotNone(self.uid(real=new[0]))
                f, = privwatch.take()
                self.assertEqual((f["kind"], f["target"]["pid"], f["target"]["user"]), ("uid_elevation", 300, "test"))

    def test_the_exec_of_another_thread_that_is_still_root(self):
        """El que bajó no es el que hace el exec: el proceso sigue siendo root, y el 0 que use después ya lo tenía."""
        self.dropped((ME, 0, 0, 0))
        self.runs(300, self.bash, uids=self.ROOT)
        privwatch.on_exec(300)
        self.assertEqual(privwatch._creds[300], self.ROOT)
        self.runs(300, self.bash, uids=(ME, 0, 0, 0))
        self.assertIsNone(self.uid())                                  # baja el real
        self.runs(300, self.bash, uids=(ME, ME, 0, ME))
        self.assertIsNone(privwatch.on_uid(300, ME, ME, 1001 * MS))    # y el efectivo, guardando el 0
        self.runs(300, self.bash, uids=(ME, 0, 0, 0))
        self.assertIsNone(self.uid(ts=1002 * MS))                      # y vuelve a él
        self.assertEqual((privwatch.take(), dict(privwatch._ahead)), ([], {}))

    def test_what_was_read_at_the_exec_goes_with_the_process(self):
        self.dropped(self.ROOT)
        privwatch.on_exec(300)
        self.assertEqual(list(privwatch._ahead), [300])
        privwatch.on_exit(300)
        self.assertEqual(dict(privwatch._ahead), {})
        self.dropped(self.ROOT)
        privwatch.on_exec(300)
        privwatch.resync(proc=self.p.root)
        self.assertEqual(dict(privwatch._ahead), {})

    def test_a_daemon_that_kept_its_0_goes_back_to_it(self):
        for real in (ME, 0):
            with self.subTest(real):
                self.fresh()
                self.dropped((real, 0, 0, 0))
                self.assertIsNone(self.uid(real=real))
                privwatch.overdue(None, 9000 * MS)
                self.assertEqual((self.why(), privwatch.take(), dict(privwatch._await)), (None, [], {}))

    def test_a_program_that_gives_root_lets_go_and_takes_it_back(self):
        """Sin un exec detrás, es el 0 que ya tenía: nada que decir."""
        for after in (lambda: privwatch.on_uid(300, ME, ME, 1001 * MS), lambda: privwatch.on_fork(300, 9300),
                      lambda: privwatch.overdue(None, 60000 * MS), lambda: privwatch.on_exit(300)):
            self.fresh()
            self.dropped((ME, 0, 0, 0), self.su)
            self.assertIsNone(self.uid())
            with mock.patch.object(privwatch, "_inside_exec", lambda *a: False), \
                    mock.patch.object(privwatch, "_raised", lambda *a: False):
                after()
            self.assertEqual((privwatch.take(), dict(privwatch._await)), ([], {}))
            self.assertIsNone(self.why())

    def test_what_another_thread_did_says_nothing_of_the_one_that_runs_the_exec(self):
        self.dropped((ME, 0, 0, 0), tid=301)
        privwatch.on_exec(300)
        self.assertEqual(privwatch._creds[300], (ME, ME, 0, 0))

    def test_read_in_time(self):
        """Lo que se leyó de verdad no se toca: si un exec cambia el guardado, el núcleo lo dice con otro aviso."""
        self.runs(300, self.bash, uids=(ME, ME, 0, ME))
        privwatch._creds[300] = self.ROOT
        privwatch.on_uid(300, ME, ME, 999 * MS)
        privwatch.on_exec(300)
        self.assertEqual(privwatch._creds[300], (ME, ME, 0, ME))


class WithoutPowers(Base):
    """Un exec puede cargar un programa que da poderes y no darle ninguno (no_new_privs, trazado, nosuid)."""
    def loaded_plain(self, pid=300):
        self.runs(pid, self.su)
        privwatch.on_exec(pid)
        self.assertEqual(privwatch.take(), [])

    def test_what_comes_later_is_not_from_its_program(self):
        self.loaded_plain()
        self.runs(300, self.su, uids=(ME, 0, 0, 0))
        self.assertEqual(self.uid()["kind"], "uid_elevation")

    def test_it_is_known_from_the_photo_too(self):
        self.runs(320, self.su, birth=520)
        privwatch.snapshot(self.p.root)
        self.runs(320, self.su, uids=(ME, 0, 0, 0), birth=520)
        self.assertEqual(self.uid(320)["kind"], "uid_elevation")

    def test_its_children_run_the_same(self):
        self.loaded_plain()
        self.runs(330, self.su, birth=530)
        privwatch.on_fork(300, 330)
        self.runs(330, self.su, uids=(ME, 0, 0, 0), birth=530)
        self.assertEqual(self.uid(330)["kind"], "uid_elevation")

    def test_another_exec_is_another_matter(self):
        self.loaded_plain()
        self.runs(300, self.bash)
        privwatch.on_exec(300)
        self.runs(300, self.su, uids=(ME, 0, 0, 0))
        self.assertIsNone(self.uid())
        privwatch.on_exec(300)
        self.assertEqual((self.why(), privwatch.take()), ("suid", []))

    def test_another_program_of_the_same_exec_is_not_it(self):
        """Lo apuntado es el programa, no el proceso: si ahora corre otro, el suyo aún no ha terminado su exec."""
        self.loaded_plain()
        su2 = os.path.join(self.p.root, "su2")
        open(su2, "w").close()
        os.chmod(su2, 0o4755)
        self.gives[su2] = "suid"
        self.runs(300, su2, uids=(ME, 0, 0, 0))
        self.assertIsNone(self.uid())
        self.assertEqual(privwatch.status()["in_exec"], 1)

    def test_a_process_that_ended_leaves_nothing(self):
        self.loaded_plain()
        self.assertIn(300, privwatch._plain)
        privwatch.feed(cn_msg(privwatch.PROC_EVENT_EXIT, 300, 300, 0, 0))
        self.assertNotIn(300, privwatch._plain)

    def test_what_the_exec_wrote_for_it(self):
        self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=auxv(ME, ME, secure=0))
        self.assertIsNone(privwatch.program_reason(300, self.su))
        self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=auxv(ME, 0))
        self.assertEqual(privwatch.program_reason(300, self.su), "suid")
        self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=auxv(ME, ME, gid=ME, egid=42))   # solo le dio un grupo
        self.assertIsNone(privwatch.program_reason(300, self.su))
        self.assertEqual(privwatch.program_reason(300, self.su, want_gid=42), "suid")
        self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=auxv(0, 0))                      # ya era root
        self.assertIsNone(privwatch.program_reason(300, self.su))

    def test_no_new_privs_when_there_is_nothing_else(self):
        d = self.runs(300, self.su, uids=(ME, 0, 0, 0))
        self.assertEqual(privwatch.program_reason(300, self.su), "suid")
        with open(os.path.join(d, "status"), "a") as f:
            f.write("NoNewPrivs:\t1\n")
        self.assertIsNone(privwatch.program_reason(300, self.su))
        with open(os.path.join(d, "auxv"), "wb") as f:       # lo escrito por su exec manda: pudo pedirlo después
            f.write(auxv(ME, 0))
        self.assertEqual(privwatch.program_reason(300, self.su), "suid")


class Auxv(Base):
    def test_both_widths(self):
        for form in ("=QQ", "=II"):
            self.runs(300, self.su, aux=auxv(ME, 0, 7, 8, form=form))
            got = privwatch._auxv(300, self.p.root)
            self.assertEqual([got[k] for k in (11, 12, 13, 14, 23)], [ME, 0, 7, 8, 1], form)

    def test_not_there_yet(self):
        self.assertIsNone(privwatch._auxv(300, self.p.root))
        for raw in (b"", b"\0" * 336, auxv(ME, 0)[:40], b"\1" * 7):
            self.runs(300, self.su, aux=raw)
            self.assertIsNone(privwatch._auxv(300, self.p.root), raw[:8])


class FileCapabilities(Base):
    """Las capacidades de un fichero no cambian de usuario en su exec: lo hace después el programa, si las recibió."""
    def setUp(self):
        super().setUp()
        privwatch._state["known_fcaps"] = frozenset({self.tool})
        self.gives[self.tool] = "fcap"

    def run_tool(self, pid, caps, birth):
        self.runs(pid, self.bash, birth=birth)
        privwatch.on_fork(200, pid)
        self.runs(pid, self.tool, birth=birth, capeff=caps)
        privwatch.on_exec(pid)
        self.runs(pid, self.tool, uids=(0,) * 4, birth=birth, capeff=caps)
        return privwatch.on_uid(pid, 0, 0, 1000 * MS)

    def test_only_with_the_one_that_changes_users(self):
        self.assertIsNone(self.run_tool(340, 1 << privwatch.CAP_SETUID, 540))
        self.assertEqual((self.why(340), privwatch.status()["in_exec"]), ("fcap", 0))
        self.assertEqual(self.run_tool(341, 0, 541)["kind"], "uid_elevation")
        self.assertEqual(self.run_tool(342, 1 << 10, 542)["kind"], "uid_elevation")

    def test_the_one_for_groups(self):
        for pid, caps, want in ((343, 1 << privwatch.CAP_SETGID, "fcap"), (344, 1 << privwatch.CAP_SETUID, None)):
            self.runs(pid, self.tool, capeff=caps)
            privwatch._note_exec(pid, self.p.root)
            self.assertEqual(privwatch.program_reason(pid, self.tool, want_gid=42), want)

    def test_one_that_already_ran(self):
        """De lo que corría antes que Arx dice algo lo que su exec le dejó escrito."""
        for aux, want in ((auxv(ME, ME, secure=0), None), (auxv(ME, ME, secure=1), "fcap"), (None, "fcap")):
            self.runs(345, self.tool, aux=aux)
            self.assertEqual(privwatch.program_reason(345, self.tool), want)


class SlowExec(Base):
    """El exec que tarda (el disco, su cuota de CPU) espera; lo que ya corre, no."""
    def setUp(self):
        super().setUp()
        self.runs(300, self.su, uids=(ME, 0, 0, 0))
        self.uid()
        self.inside = None
        m = mock.patch.object(privwatch, "_inside_exec", lambda pid, proc: self.inside)
        m.start()
        self.addCleanup(m.stop)

    def later(self, seconds, idle=True):
        at = int((1.0 + seconds) * 1e9)
        if idle:
            privwatch.feed(b"", idle_ns=at)
        else:                                    # un aviso de otro proceso: hasta ese instante está todo leído
            privwatch.feed(cn_msg(privwatch.PROC_EVENT_EXEC, 200, 200, 0, 0, ts=at))
        return privwatch.take()

    def test_not_before_its_time(self):
        self.inside = False
        for idle in (True, False):
            self.assertEqual(self.later(privwatch.AWAIT_S * 0.9, idle), [])
        self.assertIn(300, privwatch._await)

    def test_one_still_loading_waits(self):
        self.inside = True
        for s in (0.3, 5, 200, 1000):
            self.assertEqual(self.later(s), [])
        privwatch.on_exec(300)
        self.assertEqual((self.why(), privwatch.take()), ("suid", []))

    def test_one_that_runs_something_else_does_not(self):
        for idle in (True, False):
            with self.subTest(idle=idle):
                self.fresh()
                self.uid()
                self.inside = False
                f, = self.later(privwatch.AWAIT_S * 1.1, idle)
                self.assertEqual((f["kind"], f["target"]["pid"]), ("uid_elevation", 300))
                self.assertNotIn(300, privwatch._await)

    def test_on_a_processor_it_is_what_the_exec_wrote(self):
        for aux, waits in ((None, privwatch.AWAIT_MAX_S), (auxv(ME, 0), 4 * privwatch.AWAIT_S)):
            with self.subTest(waits=waits):
                self.fresh()
                self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=aux)
                self.uid()
                self.assertEqual(self.later(waits * 0.9), [])
                self.assertEqual(len(self.later(waits * 0.9 + 0.3 + waits * 0.1)), 1)
        self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=auxv(ME, ME, secure=0))
        self.fresh()
        self.assertEqual(self.uid()["kind"], "uid_elevation")       # ya había terminado, y no le dio nada

    def test_one_that_ended_is_forgotten(self):
        self.inside = False
        self.p.add(300, 200, 999, uids=(ME,) * 4, exe=self.bash)     # el número es ya de otro
        self.assertEqual(self.later(1), [])
        self.assertNotIn(300, privwatch._await)

    def test_where_it_is(self):
        mock.patch.stopall()
        with mock.patch.dict(privwatch._EXECVE, {os.uname().machine: ("221", "281")}):
            for text, want in (("221 0x0 0x0 0x0 0x0 0x0 0x0 0x7f 0x40\n", True), ("281 0x0 0x7f 0x40\n", True),
                               ("63 0x0 0x7f 0x40\n", False), ("-1 0x7f 0x40\n", False), ("running\n", None), ("", None)):
                with open(os.path.join(self.p.root, "300", "syscall"), "w") as f:
                    f.write(text)
                self.assertIs(privwatch._inside_exec(300, self.p.root), want, text)
        with mock.patch.dict(privwatch._EXECVE, clear=True):
            self.assertIsNone(privwatch._inside_exec(300, self.p.root))
        self.assertIsNone(privwatch._inside_exec(9999, self.p.root))


class Killed(Base):
    def test_while_loading(self):
        for ran, want in ((mock.Mock(st_ino=1), "suid"), (None, "none")):
            with self.subTest(want=want):
                self.fresh()
                self.runs(300, self.su, uids=(ME, 0, 0, 0))
                self.uid()
                with mock.patch.object(privcontent, "ran", return_value=ran) as asked:
                    privwatch.feed(cn_msg(privwatch.PROC_EVENT_EXIT, 300, 300, 0, 0, ts=1001 * MS))
                asked.assert_called_once_with(300, 500, self.su)
                self.assertEqual(self.why(), want)
                self.assertEqual(len(privwatch.take()), want == "none")
                self.assertNotIn(300, privwatch._creds)


class ElsewhereMounted(Base):
    """Lo que corre un proceso puede estar en un sistema de ficheros que atiende una cuenta: el hilo del conector no le
    pregunta nunca nada."""
    def test_who_answers(self):
        st, asked = os.stat(self.su), []
        with mock.patch.object(fusefence, "safe_stat", side_effect=lambda p, follow=True: asked.append(p) or answers.get(p)), \
                mock.patch.object(os, "stat", side_effect=AssertionError):
            exe, root, there = "/proc/300/exe", "/proc/300/root", "/proc/300/root/usr/bin/su"
            answers = {exe: st, root: st, there: st}
            self.assertIs(privwatch._same_file("/usr/bin/su", 300, "/proc"), st)
            self.assertEqual(asked, [exe, root, there])
            del answers[there]
            self.assertIsNone(privwatch._same_file("/usr/bin/su", 300, "/proc"))
            answers.clear()
            self.assertIsNone(privwatch._same_file("/usr/bin/su", 300, "/proc"))
            self.assertIsNone(privwatch._exe_stat(300, "/proc"))

    def test_what_cannot_be_asked_gives_no_reason(self):
        self.runs(300, self.su)
        privwatch.on_exec(300)
        self.assertIn(300, privwatch._plain)
        with mock.patch.object(privwatch, "_exe_stat", return_value=None):
            self.assertFalse(privwatch._plain_still(300, self.p.root))
            privwatch.on_exec(300)
            self.assertNotIn(300, privwatch._plain)
            with mock.patch.object(fusefence, "safe_stat", return_value=None):
                self.assertIsNone(privwatch._ran_reason(300, 500, self.su, None, self.p.root))


    def test_its_root_and_its_mount(self):
        st = os.stat("/")
        with mock.patch.object(fusefence, "safe_stat", return_value=st) as looked, \
                mock.patch.object(fusefence, "last_why", return_value="missing") as why:
            self.assertTrue(privwatch._host_root(300, "/proc"))
            looked.assert_called_once_with("/proc/300/root")
            looked.return_value = os.stat(self.su)
            self.assertFalse(privwatch._host_root(300, "/proc"))
            looked.return_value = None
            self.assertTrue(privwatch._host_root(300, "/proc"))       # ya no está: como hasta ahora
            why.return_value = "risky"
            self.assertFalse(privwatch._host_root(300, "/proc"))
        for flags, applies in ((0, True), (getattr(os, "ST_NOSUID", 2), False)):
            fd = os.open(self.su, os.O_RDONLY)
            with mock.patch.object(fusefence, "safe_open", return_value=fd) as opened, \
                    mock.patch.object(os, "statvfs", side_effect=AssertionError), \
                    mock.patch.object(os, "fstatvfs", return_value=mock.Mock(f_flag=flags)):
                self.assertIs(privwatch._suid_applies(300, "/proc"), applies)
                self.assertEqual(opened.call_args[0][0], "/proc/300/exe")
            with self.assertRaises(OSError):
                os.fstat(fd)                                          # no se queda abierto
        with mock.patch.object(fusefence, "safe_open", return_value=None):
            self.assertFalse(privwatch._suid_applies(300, "/proc"))


class LostNotices(Base):
    """Si el núcleo tiró avisos, el orden no se puede saber: decide lo que el exec dejó escrito."""
    def escalate(self, aux):
        self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=aux)
        return self.uid()

    def test_the_end_of_its_exec_may_be_among_them(self):
        for aux in (auxv(ME, 0), None):
            with self.subTest(aux=aux is not None):
                self.fresh()
                self.escalate(aux)
                privwatch.lost()
                self.runs(300, self.su, uids=(0,) * 4, aux=aux)
                self.uid(real=0)
                self.assertEqual((privwatch.take(), self.why()), ([], "suid"))

    def test_one_that_changes_while_it_doubts(self):
        """El aviso llega después de la pérdida; el del final de su exec pudo ser de los perdidos."""
        for before, found in ((True, 0), (False, 1)):
            with self.subTest(before=before):
                privwatch._state["lost_at"] = 0.0
                self.fresh()
                self.runs(300, self.bash)
                if before:
                    privwatch.lost()
                self.escalate(auxv(ME, 0))
                self.runs(300, self.su, uids=(0,) * 4, aux=auxv(ME, 0))
                self.uid(real=0)
                self.assertEqual(len(privwatch.take()), found)

    def test_what_it_wrote_decides(self):
        self.escalate(None)
        privwatch.lost()
        self.runs(300, self.su, uids=(0,) * 4, aux=auxv(ME, ME, secure=0))
        self.uid(real=0)
        self.assertEqual((len(privwatch.take()), self.why()), (1, "none"))

    def test_one_that_changed_in_the_gap(self):
        for aux, found in ((auxv(ME, 0), 0), (auxv(ME, ME, secure=0), 1)):
            with self.subTest(found=found):
                self.fresh()
                self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=aux)
                privwatch.lost()
                self.assertEqual(len(privwatch.take()), found)

    def test_waiting_it_is_settled_by_what_it_wrote(self):
        self.escalate(None)
        privwatch.lost()
        self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=auxv(ME, 0))
        with mock.patch.object(privwatch, "_inside_exec", return_value=False):
            privwatch.feed(b"", idle_ns=int(1.3e9))
        self.assertEqual((self.why(), privwatch.take(), len(privwatch._await)), ("suid", [], 0))

    def test_how_long_it_doubts(self):
        self.assertFalse(privwatch._lossy())
        privwatch.lost()
        self.assertTrue(privwatch._lossy())
        with mock.patch.object(privwatch.time, "time", return_value=time.time() + privwatch.LOSSY_S + 1):
            self.assertFalse(privwatch._lossy())
            privwatch._state["behind"] = True
            self.assertTrue(privwatch._lossy())

    def test_what_was_noted_before_is_looked_at_again(self):
        self.runs(300, self.su)
        privwatch.on_exec(300)
        self.assertIn(300, privwatch._plain)
        self.runs(300, self.bash)                       # ejecutó otra cosa en lo que se perdió
        privwatch.lost()
        self.assertNotIn(300, privwatch._plain)


class Reader(Base):
    def test_after_a_loss_it_drains_and_looks_again(self):
        """El núcleo dice una vez que perdió avisos, y no lo repite hasta que la cola se vacía."""
        waits, calls, _fed = self.reads(OSError(errno.ENOBUFS, "x"), b"", BlockingIOError())
        self.assertEqual(calls, [(False, True), (True, False)])
        self.assertEqual(waits, [cnsilence.BEAT_S, 0.0, cnsilence.BEAT_S])

    def test_with_an_exec_half_done_it_wakes_up_without_notices(self):
        def enters():
            privwatch._await[300] = {}
            return b"a"

        def ends():
            privwatch._await.clear()
            return b"b"
        waits, _calls, fed = self.reads(enters, TimeoutError(), ends, b"c")
        self.assertEqual(waits, [cnsilence.BEAT_S, privwatch.AWAIT_S, cnsilence.BEAT_S])
        self.assertEqual([(data, bool(idle)) for data, idle in fed], [(b"a", False), (b"", True), (b"b", False), (b"c", False)])

    def reads(self, *steps):
        """El lector con esos avisos o errores, uno por lectura: (lo que espera cada vez que cambia, las pérdidas que
        trata, lo que entrega)."""
        steps = [*steps, KeyboardInterrupt()]
        waits, calls, fed = [], [], []

        class Sock:
            def settimeout(self, value):
                waits.append(value)

            def recv(self, size):
                step = steps.pop(0)
                if isinstance(step, BaseException):
                    raise step
                return step() if callable(step) else step

            def __getattr__(self, name):
                return lambda *a, **k: None

        started = {}

        class Thread:
            def __init__(self, target=None, args=(), **kw):
                started["loop"] = lambda: target(*args)

            def start(self):
                pass

            def is_alive(self):
                return True

        def lost(enforce=None, again=False):
            calls.append((again, privwatch._state["behind"]))

        self.addCleanup(privwatch._state.pop, "reader", None)
        ear = mock.Mock(quiet=lambda sock: sock)
        with mock.patch.object(cnsilence, "Ear", return_value=ear), \
                mock.patch.object(privwatch, "_subscribe", Sock), mock.patch.object(privwatch, "lost", lost), \
                mock.patch.object(privwatch, "feed", lambda data, enforce=None, idle_ns=0: fed.append((data, idle_ns))), \
                mock.patch.object(privwatch.threading, "Thread", Thread), \
                mock.patch.object(os, "geteuid", lambda: 0, create=True):
            self.assertTrue(privwatch.start_reader(lambda: False))
            with self.assertRaises(KeyboardInterrupt):
                started["loop"]()
        return waits, calls, fed

    def test_the_second_look_is_the_same_loss(self):
        privwatch.lost()
        privwatch.lost(again=True)
        self.assertEqual(privwatch.status()["lost"], 1)


if __name__ == "__main__":
    unittest.main()

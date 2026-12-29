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

from arx import config  # noqa: E402
from arx.modules import (cnsilence, execfanwatch, fusefence, intrusion, privcontent, privwatch,  # noqa: E402
                         procsig, response)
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
        self.now = 900 * MS                                            # cuándo se lee cada aviso
        for name, new in (("_own", lambda pid: False), ("_name", lambda uid: {ME: "test"}.get(uid)),
                          ("sensitive_gids", lambda: {42: "shadow"}),
                          ("file_reason", lambda pid, exe, want=None, proc=None: self.gives.get(exe)),
                          ("_check_content", lambda *a: self.content.append(a[0])),
                          ("_now_ns", lambda: self.now)):
            m = mock.patch.object(privwatch, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.missed = mock.patch.object(execfanwatch, "missed", return_value=False).start()   # no falta ningún aviso
        self.addCleanup(mock.patch.stopall)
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
        privcontent.reset()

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
                self.now = 1010 * MS
                read = self.ROOT if new[0] == 0 else (ME, 0, 0, 0)
                self.dropped(read)
                self.runs(300, self.bash, uids=then or read)
                privwatch.on_exec(300)
                self.assertEqual(privwatch._creds[300], then or read)
                self.runs(300, self.bash, uids=read)
                self.assertIsNotNone(self.uid(real=new[0]))
                f, = privwatch.take()
                self.assertEqual((f["kind"], f["target"]["pid"], f["target"]["user"]), ("uid_elevation", 300, "test"))

    def test_and_runs_several_programs_first(self):
        """Lo que dejó el primer exec vale para los siguientes, y para lo que nazca de él, hasta que haya otro cambio."""
        for between in (lambda: privwatch.on_exec(300, 996 * MS), lambda: privwatch.on_fork(300, 340, ts=996 * MS)):
            for new, read in (((0, 0), self.ROOT), ((ME, 0), self.ROOT), ((ME, 0), (ME, 0, 0, 0))):
                with self.subTest(new=new, read=read):
                    self.fresh()
                    self.now = 1010 * MS
                    self.dropped(read)
                    self.runs(340, self.bash, uids=read, birth=540)
                    privwatch._creds.pop(340, None)
                    privwatch.on_exec(300, 995 * MS)
                    between()
                    pid = 340 if 340 in privwatch._creds else 300
                    self.assertIsNotNone(self.uid(pid, real=new[0]))
                    self.assertEqual([f["target"]["pid"] for f in privwatch.take()], [pid])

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


class ReadAfterTheNext(Base):
    """Dos exec seguidos en un mismo proceso (`sh -c "exec sudo …"`), leídos cuando ya corre lo del segundo."""
    ROOTED = (ME, 0, 0, 0)

    def opened(self, path, ns, then=None, pid=300, birth=500, applies=True):
        """Lo que se apuntó del aviso de fanotify de un programa que da poderes."""
        st = os.stat(path)
        prev = privcontent._ran.get(pid)
        if prev and prev["then"] is None:
            prev["then"] = ns
        privcontent._ran[pid] = {
            "birth": birth, "at": time.monotonic(), "ns": ns, "path": path, "applies": applies, "then": then, "prev": prev,
            "st": mock.Mock(st_uid=0, st_gid=0, st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino)}

    def noted(self, at=1001 * MS, inside=False):
        """El aviso del exec de bash (990 ms), leído con su ya cargado."""
        self.fresh()
        privwatch._ended.clear()
        self.now = at
        self.runs(300, self.su, uids=self.ROOTED)
        with mock.patch.object(privwatch, "_inside_exec", lambda *a: inside):
            privwatch.on_exec(300, 990 * MS)
        self.assertIn(300, privwatch._plain)

    def test_the_second_gives_its_powers(self):
        for at, inside in ((1001 * MS, False), (999 * MS, None), (999 * MS, True), (10, True)):
            with self.subTest(at=at, inside=inside):
                self.noted(at, inside)
                self.assertIsNone(self.uid())
                self.assertEqual((privwatch.status()["in_exec"], privwatch.take()), (1, []))
                privwatch.on_exec(300, 1002 * MS)
                self.assertEqual((self.why(), privwatch.take(), dict(privwatch._plain)), ("suid", [], {}))

    def test_read_before_the_change_it_is_the_one_that_ran(self):
        self.noted(at=999 * MS)
        self.assertEqual(self.uid()["kind"], "uid_elevation")

    def test_without_the_end_of_an_exec_it_is_not_from_its_program(self):
        for after in (lambda: privwatch.on_uid(300, 0, 0, 1002 * MS), lambda: privwatch.on_fork(300, 9300, ts=1002 * MS)):
            self.noted()
            self.assertIsNone(self.uid())
            after()
            f, = privwatch.take()
            self.assertEqual((f["kind"], f["target"]["pid"]), ("uid_elevation", 300))

    def test_the_exec_that_ends_is_of_another_program(self):
        """Lo dice el orden: el que da poderes lo cargó el exec anterior, o abrió otra cosa antes de que terminara este."""
        for ns, then, gives in ((989 * MS, None, False), (995 * MS, 1001 * MS, False), (995 * MS, 1003 * MS, True),
                                (995 * MS, None, True)):
            with self.subTest(ns=ns, then=then):
                self.noted()
                self.opened(self.su, ns, then)
                self.assertIsNone(self.uid())
                self.runs(300, self.tool, uids=self.ROOTED)
                privwatch.on_exec(300, 1002 * MS)
                self.assertEqual(self.why(), "suid" if gives else "none")
                self.assertEqual(len(privwatch.take()), not gives)

    def test_one_that_is_traced_is_not_enough(self):
        for tracer, ns, gives in ((0, 989, True), (77, 989, False), (77, 995, True)):
            with self.subTest(tracer=tracer, ns=ns):
                self.noted()
                self.opened(self.su, ns * MS)
                self.assertIsNone(self.uid())
                with open(os.path.join(self.p.root, "300", "status"), "a") as f:
                    f.write(f"TracerPid:\t{tracer}\n")
                privwatch.on_exec(300, 1002 * MS)
                self.assertEqual(len(privwatch.take()), not gives)

    def test_it_ends_while_loading(self):
        for ns, gives in ((995 * MS, True), (989 * MS, False)):
            self.noted()
            self.opened(self.su, ns)
            self.assertIsNone(self.uid())
            os.unlink(os.path.join(self.p.root, "300", "exe"))
            privwatch.on_exit(300)
            self.assertEqual(len(privwatch.take()), not gives)

    def test_what_is_noted_goes_to_the_child_only_if_it_was_read_before(self):
        self.noted()
        self.runs(330, self.bash, birth=530)
        privwatch.on_fork(300, 330, ts=995 * MS)                       # nació antes: lo suyo es lo que corre él
        self.assertNotIn(330, privwatch._plain)
        self.runs(331, self.su, birth=531)
        privwatch.on_fork(300, 331, ts=995 * MS)
        self.assertGreaterEqual(privwatch._plain[331][2], 1001 * MS)
        self.runs(332, self.bash, birth=532)
        privwatch.on_fork(300, 332, ts=1005 * MS)
        self.assertEqual(privwatch._plain[332], privwatch._plain[300])



class ItsOwnProgramAgain(Base):
    """Un demonio sin poderes que lanza un hijo y este ejecuta otra vez el mismo programa set-uid, ya con ellos."""
    ROOTED, opened = ReadAfterTheNext.ROOTED, ReadAfterTheNext.opened

    def child(self, aux=None):
        self.fresh()
        privwatch._ended.clear()
        self.now = 900 * MS
        self.runs(300, self.su)
        privwatch.on_exec(300, 890 * MS)
        self.runs(330, self.su, birth=530)
        privwatch.on_fork(300, 330, ts=950 * MS)
        self.assertIn(330, privwatch._plain)
        self.now = 1001 * MS
        self.runs(330, self.su, uids=self.ROOTED, aux=aux, birth=530)

    def test_a_child_that_runs_it_again_gets_its_powers(self):
        for ns, aux in ((999 * MS, auxv(ME, 0)), (1002 * MS, auxv(ME, 0)), (999 * MS, None)):
            with self.subTest(ns=ns, aux=aux):
                self.child(aux)
                self.opened(self.su, ns, pid=330, birth=530)
                self.assertIsNone(self.uid(330))
                self.assertEqual((privwatch.status()["in_exec"], self.why(330)), (1, None))
                privwatch.on_exec(330, 1003 * MS)
                self.assertEqual((self.why(330), privwatch.take()), ("suid", []))

    def test_the_same_process_too(self):
        self.child()
        privwatch._ended[330] = 960 * MS
        self.opened(self.su, 955 * MS, 990 * MS, pid=330, birth=530)
        self.opened(self.su, 999 * MS, pid=330, birth=530)
        self.assertIsNone(self.uid(330))
        privwatch.on_exec(330, 1003 * MS)
        self.assertEqual((self.why(330), privwatch.take()), ("suid", []))

    def test_only_if_it_was_opened_again(self):
        self.child(auxv(ME, 0))
        self.assertEqual(self.uid(330)["kind"], "uid_elevation")
        self.child(auxv(ME, 0))
        privwatch._ended[330] = 960 * MS
        self.opened(self.su, 955 * MS, pid=330, birth=530)
        self.assertEqual(self.uid(330)["kind"], "uid_elevation")

    def test_what_was_loaded_gave_nothing(self):
        self.child(auxv(ME, ME, secure=0))
        self.opened(self.su, 999 * MS, pid=330, birth=530)
        self.assertEqual(self.uid(330)["kind"], "uid_elevation")

    def test_without_the_end_of_that_exec(self):
        self.child(auxv(ME, 0))
        self.opened(self.su, 999 * MS, pid=330, birth=530)
        self.assertIsNone(self.uid(330))
        privwatch.on_uid(330, 0, 0, 1002 * MS)
        self.assertEqual([f["kind"] for f in privwatch.take()], ["uid_elevation"])

    def test_with_its_notice_unread_or_lost(self):
        for read, lost in ((False, False), (True, True)):
            with self.subTest(read=read, lost=lost), mock.patch.object(execfanwatch, "caught_up", return_value=read):
                self.missed.return_value = lost
                self.child(auxv(ME, 0))
                self.assertIsNone(self.uid(330))
                self.assertEqual(privwatch.status()["in_exec"], 1)
                privwatch.on_exec(330, 1003 * MS)
                self.assertEqual((self.why(330), privwatch.take()), ("suid", []))
        self.missed.return_value = False


class InItsPlace(ReadAfterTheNext):
    """Un programa que da poderes y pone la orden en su mismo proceso (doas, pkexec): al leer el cambio ya corre la orden."""
    def setUp(self):
        super().setUp()
        self.now = 1010 * MS
        privwatch._ended[300] = 990 * MS
        self.runs(300, self.tool, uids=(0,) * 4)

    def test_it_was_the_one_before(self):
        for system, applies, known, want in (((self.p.root,), False, (), "suid"), ((), True, (), "suid-unverified"),
                                             ((), False, (self.su,), "learned")):
            with self.subTest(want), mock.patch.object(privwatch, "SYSTEM_DIRS", system or ("/none/",)):
                self.fresh()
                privwatch._ended[300] = 990 * MS
                privwatch.set_known(suid=known)
                self.opened(self.su, 995 * MS, 1004 * MS, applies=applies)
                self.assertIsNone(self.uid())
                self.assertIsNone(self.why())
                privwatch.on_exec(300, 1002 * MS)
                self.assertEqual((self.why(), privwatch.take()), (want, []))
                self.assertIsNone(privwatch.on_uid(300, 0, 0, 1003 * MS))
                privwatch.on_exec(300, 1005 * MS)
                self.assertEqual(privwatch.take(), [])

    def test_there_was_none(self):
        """Sin un programa que los dé, o con el de un exec que ya había terminado, se para al leerlo."""
        for ns, path, applies in ((None, None, True), (989 * MS, self.su, True), (995 * MS, self.bash, True),
                                  (995 * MS, self.su, False)):
            with self.subTest(ns=ns, path=path):
                self.fresh()
                privcontent.reset()
                if path:
                    self.opened(path, ns, applies=applies)
                self.assertEqual(self.uid()["target"]["exe"], self.tool)

    def test_and_then_another_that_gives_them(self):
        """`doas su -`: el segundo, ya como root, no recibe nada del suyo; se lo dio el primero."""
        doas = os.path.join(self.p.root, "doas")
        open(doas, "w").close()
        os.chmod(doas, 0o4755)
        self.gives[doas] = "suid"
        for first, second in ((doas, self.su), (doas, doas)):
            for now in (second, self.tool):
                with self.subTest(second=second, now=now):
                    self.fresh()
                    privcontent.reset()
                    privwatch._ended[300] = 990 * MS
                    self.runs(300, now, uids=(0,) * 4, aux=auxv(0, 0, 0, 0, secure=0))
                    self.opened(first, 995 * MS)
                    self.opened(second, 1004 * MS)
                    self.assertIsNone(self.uid())
                    privwatch.on_exec(300, 1002 * MS)
                    self.assertEqual((privwatch._why[(300, 500)]["exe"], privwatch.take()), (doas, []))

    def test_and_the_other_is_still_loading(self):
        """El segundo, a medias: su vector aún está en blanco. El exec que termina es el del primero."""
        doas = os.path.join(self.p.root, "doas")
        open(doas, "w").close()
        os.chmod(doas, 0o4755)
        self.gives[doas] = "suid"
        for aux in (b"\0" * 16, auxv(0, 0, 0, 0, secure=0)[:32], None):
            with self.subTest(aux=aux):
                self.fresh()
                privwatch._ended[300] = 990 * MS
                self.runs(300, self.su, uids=(0,) * 4, aux=aux)
                self.opened(doas, 995 * MS)
                self.opened(self.su, 1004 * MS)
                self.assertIsNone(self.uid())
                privwatch.on_exec(300, 1002 * MS)
                self.assertEqual((privwatch._why[(300, 500)]["exe"], self.why(), privwatch.take()), (doas, "suid-unverified", []))
                self.assertIsNone(privwatch.on_uid(300, 0, 0, 1003 * MS))
                privwatch.on_exec(300, 1015 * MS)
                self.assertEqual(privwatch.take(), [])

    def test_the_one_that_loads_did_not_end_before(self):
        """A medias al mirarlo, y termina un exec de antes: no es el suyo, y sin otro que lo explique no hay razón."""
        for end, missed, want in ((1002 * MS, False, [True]), (1002 * MS, True, [False]), (1011 * MS, False, [])):
            with self.subTest(end=end, missed=missed):
                self.fresh()
                self.missed.return_value = missed
                privwatch._ended[300] = 990 * MS
                self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=b"\0" * 16)
                self.opened(self.su, 1004 * MS)
                self.assertIsNone(self.uid())
                privwatch.on_exec(300, end)
                self.assertEqual([f["target"].get("via") != "unseen" for f in privwatch.take() if f["kind"] == "uid_elevation"],
                                 want)
                if end > self.now:
                    self.assertEqual((privwatch._why[(300, 500)]["exe"], self.why()), (self.su, "suid"))

    def test_alone_it_is_the_one_that_runs(self):
        """El único que da poderes, con su exec ya terminado al mirarlo, o ya terminado él: no hay otro que buscar."""
        for aux in (auxv(ME, 0), b"", None):
            for old in (None, 985 * MS):
                with self.subTest(aux=aux, old=old):
                    self.fresh()
                    privwatch._ended[300] = 990 * MS
                    self.runs(300, self.su, uids=(ME, 0, 0, 0), aux=aux)
                    if old:
                        self.opened(self.su, old)
                    self.opened(self.su, 995 * MS)
                    self.assertIsNone(self.uid())
                    privwatch.on_exec(300, 1002 * MS)
                    self.assertEqual((privwatch._why[(300, 500)]["exe"], self.why(), privwatch.take()), (self.su, "suid", []))

    def test_the_second_is_not_the_first(self):
        """El primero se abrió en un exec que ya había terminado, y el que corre no recibió nada: es del que corre."""
        self.runs(300, self.su, uids=(0,) * 4, aux=auxv(0, 0, 0, 0, secure=0))
        self.opened(self.su, 985 * MS)
        self.opened(self.su, 1004 * MS)
        self.assertEqual(self.uid()["target"]["exe"], self.su)

    def test_its_exec_has_to_have_ended(self):
        """El aviso de que terminó ya estaba en la cola: leída entera sin él, el cambio es de lo que corre."""
        self.opened(self.su, 995 * MS)
        self.assertIsNone(self.uid())
        privwatch.feed(b"", idle_ns=1011 * MS)
        self.assertEqual(privwatch.take(), [])
        privwatch.feed(b"", idle_ns=1012 * MS)
        f, = privwatch.take()
        self.assertEqual((f["kind"], f["target"]["exe"]), ("uid_elevation", self.tool))

    def test_an_exec_that_ends_after_reading_it_is_of_what_was_running(self):
        for end, gives in ((1009 * MS, True), (1011 * MS, False)):
            with self.subTest(end=end):
                self.fresh()
                privwatch._ended[300] = 990 * MS
                self.opened(self.su, 995 * MS, 1012 * MS)
                self.assertIsNone(self.uid())
                privwatch.on_exec(300, end)
                self.assertEqual(len(privwatch.take()), not gives)

    def test_with_lost_notices_its_order_is_enough(self):
        self.opened(self.su, 995 * MS)
        self.assertIsNone(self.uid())
        privwatch._await[300]["lost"] = True
        privwatch.feed(b"", idle_ns=1012 * MS)
        self.assertEqual((self.why(), privwatch.take()), ("suid-unverified", []))


class NotSeen(Base):
    """Lo mismo, cuando falta el aviso que dice qué programa se abrió: no hay lector, o se perdieron avisos."""
    opened = ReadAfterTheNext.opened

    def setUp(self):
        super().setUp()
        self.now = 1010 * MS
        self.stops = mock.patch.object(procsig, "send", return_value=True).start()
        self.dropped()

    def dropped(self):
        self.fresh()
        self.missed.return_value = True
        privwatch._ended[300] = 990 * MS
        self.runs(300, self.tool, uids=(0,) * 4, aux=auxv(0, 0, 0, 0, secure=0))

    def test_it_warns_and_stops_nothing(self):
        for admins, sev in (({0}, "high"), ({0, ME}, "med")):
            with self.subTest(sev):
                self.dropped()
                privwatch.set_admins(admins, nonadmins={ME} - admins)
                self.assertIsNone(self.uid(enforce=True))
                self.assertEqual(privwatch.take(), [])
                privwatch.on_exec(300, 1002 * MS)
                f, = privwatch.take()
                self.assertEqual((f["kind"], f["sev"], f["harm"], f["target"]["via"], f["target"]["stopped"]),
                                 ("uid_elevation", sev, [], "unseen", False))
                self.assertEqual((f["fp_key"], self.why()), (f"uid_elevation|unseen|{self.tool}|test", "unseen"))
                self.assertNotIn(300, privwatch._marked)
                self.assertIsNone(privwatch.on_uid(300, 0, 0, 1003 * MS, enforce=True))
                privwatch.on_exec(300, 1005 * MS)
                self.assertEqual(privwatch.take(), [])
        self.stops.assert_not_called()

    def test_with_its_notice_there_is_no_doubt(self):
        self.opened(self.su, 995 * MS, 1004 * MS)
        self.assertIsNone(self.uid())
        privwatch.on_exec(300, 1002 * MS)
        self.assertEqual((self.why(), privwatch.take()), ("suid-unverified", []))

    def test_without_the_end_of_an_exec_it_is_stopped(self):
        """Ninguno terminó tras el cambio: no pasó por un programa que ponga otro en su lugar."""
        def ends():
            privwatch.feed(b"", idle_ns=1013 * MS)

        for name, then in (("la cola, vacía", ends), ("otro cambio", lambda: self.uid(real=0, ts=1003 * MS, enforce=True)),
                           ("un hijo", lambda: privwatch.on_fork(300, 301, True)),
                           ("un exec de después", lambda: privwatch.on_exec(300, 1011 * MS))):
            with self.subTest(name), mock.patch.dict(privwatch._state, enforce_fn=lambda: True):
                self.dropped()
                self.stops.reset_mock()
                self.assertIsNone(self.uid(enforce=True))
                with mock.patch.object(privwatch, "_contain_later", privwatch._push):
                    then()
                self.assertTrue(self.stops.called)
                self.assertEqual(self.why(), "none")

    def test_what_has_not_the_shape_of_an_exec_is_stopped_at_once(self):
        with mock.patch.object(privwatch, "_contain_later", privwatch._push):
            self.assertEqual(self.uid(real=0, enforce=True)["sev"], "crit")
        self.assertTrue(self.stops.called)

    def test_with_lost_notices_too(self):
        """Falta también el del final de su exec: lo que llegue después no lo desmiente."""
        for name, then in (("la cola", lambda: privwatch.feed(b"", idle_ns=1013 * MS)),
                           ("otro cambio", lambda: privwatch.on_uid(300, 0, 0, 1003 * MS)),
                           ("termina", lambda: privwatch.on_exit(300))):
            for opened, want in ((False, ["unseen"]), (True, [])):
                with self.subTest(name, opened=opened), mock.patch.object(privwatch, "_lossy", lambda: True):
                    self.dropped()
                    privcontent.reset()
                    if opened:
                        self.opened(self.su, 995 * MS, 1004 * MS)
                    self.assertIsNone(self.uid())
                    then()
                    self.assertEqual([f["target"]["via"] for f in privwatch.take()], want)

    def test_when_one_can_be_missing(self):
        mock.patch.stopall()
        lines = ("1 0 8:1 / / rw - ext4 /dev/sda1 rw", "2 1 8:2 / /data rw - ext4 /dev/sda2 rw",
                 "3 1 0:40 / /home rw,nosuid - nfs4 nas:/home rw")
        usr, snap = "4 1 0:41 / /usr rw - nfs4 nas:/usr rw", "5 1 7:0 / /snap/snapd/9 ro - squashfs /dev/loop0 ro"
        for why, more, at, state, want in (
                ("todo marcado", (), {"8:1": 1.0}, {}, False), ("sin lector", (), {"8:1": 1.0}, {"running": False}, True),
                ("se perdió alguno", (), {"8:1": 1.0}, {"whole_from": 12.0}, True), ("la raíz, sin marcar", (), {}, {}, True),
                ("uno que no se puede marcar", (usr,), {"8:1": 1.0}, {}, True),
                ("uno recién montado", (snap,), {"8:1": 1.0}, {}, True),
                ("y marcado después", (snap,), {"8:1": 1.0, "7:0": 12.0}, {}, True),
                ("y marcado antes", (snap,), {"8:1": 1.0, "7:0": 10.0}, {}, False),
                ("lo de debajo de otro", (usr.replace("0:41", "8:1"),), {"8:1": 1.0}, {}, False),
                ("uno que no los da", (snap.replace(" ro -", " ro,nosuid -"),), {"8:1": 1.0}, {}, False)):
            table = config.parse_mountinfo("\n".join((*lines, *more)))
            with self.subTest(why), mock.patch.dict(execfanwatch._marked_at, at, clear=True), \
                    mock.patch.dict(execfanwatch._state, {"running": True, "whole_from": 10.0, **state}), \
                    mock.patch.object(config, "mount_table", return_value=table):
                self.assertIs(execfanwatch.missed(11.0, ("/usr/bin/", "/snap/")), want)
        with mock.patch.dict(execfanwatch._state, {"running": True, "whole_from": 10.0}), \
                mock.patch.object(config, "mount_table", return_value=None):
            self.assertTrue(execfanwatch.missed(11.0, ("/usr/bin/",)))

    def test_it_is_only_evidence(self):
        self.assertIsNone(self.uid(enforce=True))
        privwatch.on_exec(300, 1002 * MS)
        f, = privwatch.take()
        self.assertEqual(intrusion.signal_of(f), (intrusion.PRIVESC, 2))
        self.assertEqual(response.classify(f)["tier"], 0)
        self.assertEqual(intrusion.signal_of({**f, "target": {**f["target"], "via": "connector"}})[1], 3)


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

    def test_noted_after_letting_them_go(self):
        """Leídas después del cambio, ya pudo soltarlas: valen las que da su fichero."""
        for given, nnp, at, want in ((1 << privwatch.CAP_SETUID, 0, 1001, "fcap"), (1 << 10, 0, 1001, "none"),
                                     (1 << privwatch.CAP_SETUID, 1, 1001, "none"),
                                     (1 << privwatch.CAP_SETUID, 0, 900, "none")):
            with self.subTest(given=given, nnp=nnp, at=at), mock.patch.object(privwatch, "_file_caps", lambda *a: given):
                self.fresh()
                self.now = at * MS
                d = self.runs(300, self.tool, capeff=0)
                with open(os.path.join(d, "status"), "a") as f:
                    f.write(f"NoNewPrivs:\t{nnp}\n")
                privwatch.on_exec(300, 990 * MS)
                d = self.runs(300, self.tool, uids=(0,) * 4, capeff=0)
                with open(os.path.join(d, "status"), "a") as f:
                    f.write(f"NoNewPrivs:\t{nnp}\n")
                privwatch.on_uid(300, 0, 0, 1000 * MS)
                self.assertEqual((self.why(), len(privwatch.take())), (want, want == "none"))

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


class EndedBeforeItsTurn(Base):
    """Un programa que da poderes y dura milisegundos (`exim4 -q`, `sudo -V`): termina entre leer cuál corría y
    compararlo, porque este hilo tuvo que esperar su turno."""

    def setUp(self):
        super().setUp()
        self.asked = mock.patch.object(privcontent, "ran", return_value=None).start()
        mock.patch.object(privwatch, "_gives", lambda st, want=None: "suid" if st is not None and st.st_mode & 0o4000
                          else None).start()
        mock.patch.object(privwatch, "SYSTEM_DIRS", (self.p.root + "/",)).start()
        mock.patch.object(privwatch, "_queue_verify").start()

    def ends(self, exe=None, state="Z", threads=1, **kw):
        """Lo cargó, y termina en cuanto se lee qué programa era."""
        self.fresh()
        privcontent._ran.clear()
        d = self.runs(300, exe or self.su, uids=kw.pop("uids", (ME, 0, 0, 0)))

        def late(*a):
            os.unlink(os.path.join(d, "exe"))
            for i in range(threads):
                os.makedirs(os.path.join(d, "task", str(300 + i)), exist_ok=True)
            with open(os.path.join(d, "stat"), "r+") as f:
                text = f.read().replace(") S ", f") {state} ")
                f.seek(0)
                f.write(text)
        with mock.patch.object(privwatch, "program_reason", side_effect=late):
            return self.uid(**kw)

    def test_its_exec_ended_after_the_change(self):
        self.assertIsNone(self.ends())
        self.asked.assert_not_called()                  # no hay a quién parar: no espera a nada
        self.assertEqual(privwatch.take(), [])
        privwatch.on_exec(300, 899 * MS)
        self.assertEqual((self.why(), privwatch.take()), ("suid", []))

    def test_through_the_connector(self):
        self.assertIsNone(self.ends())
        privwatch.feed(cn_msg(privwatch.PROC_EVENT_EXEC, 300, 300, 0, 0, ts=899 * MS)
                       + cn_msg(privwatch.PROC_EVENT_UID, 300, 300, 0, 0, ts=899 * MS + 1)
                       + cn_msg(privwatch.PROC_EVENT_EXIT, 300, 300, 0, 0, ts=899 * MS + 2))
        self.assertEqual(privwatch.take(), [])

    def test_with_no_end_of_an_exec_it_is_said(self):
        for name, then in (("terminó", lambda: privwatch.on_exit(300)),
                           ("otro cambio", lambda: privwatch.on_uid(300, 0, 0, 899 * MS)),
                           ("la cola, vacía", lambda: privwatch.feed(b"", idle_ns=903 * MS))):
            with self.subTest(name):
                self.assertIsNone(self.ends())
                then()
                f, = privwatch.take()
                self.assertEqual((f["kind"], f["sev"], f["target"]["exe"]), ("uid_elevation", "crit", self.su))

    def test_what_does_not_explain_it(self):
        for name, kw in (("no es de un exec", {"real": 0, "uids": (0,) * 4}), ("un programa cualquiera", {"exe": self.bash}),
                         ("sigue vivo", {"state": "S"}), ("con hilos vivos", {"threads": 2})):
            with self.subTest(name):
                self.assertEqual(self.ends(**kw)["kind"], "uid_elevation")

    def test_after_a_loss_there_is_no_order_to_look_at(self):
        self.runs(300, self.su, uids=(ME, 0, 0, 0))
        with mock.patch.object(privwatch, "program_reason", return_value=None), \
                mock.patch.object(privwatch, "_exe_stat", return_value=None), \
                mock.patch.object(privwatch, "_over", return_value=True):
            self.assertIsNone(privwatch._judge(300, (ME,) * 4, 0, None, "uid"))
        self.assertEqual((self.why(), privwatch.take()), ("suid", []))


class NoticesStillUnread(Base):
    """`doas id`: ya corre la orden, y el lector de fanotify aún no ha leído qué programa se abrió."""
    opened = ReadAfterTheNext.opened

    def setUp(self):
        super().setUp()
        self.now = 1010 * MS
        self.read = mock.patch.object(execfanwatch, "caught_up", return_value=False).start()
        privwatch._ended[300] = 990 * MS
        self.runs(300, self.tool, uids=(0,) * 4, aux=auxv(0, 0, 0, 0, secure=0))
        self.assertIsNone(self.uid())
        privwatch.on_exec(300, 1002 * MS)
        self.assertEqual(privwatch.take(), [])

    def test_once_read_it_says_which_one_it_was(self):
        privwatch.feed(b"", idle_ns=1300 * MS)
        self.assertEqual((privwatch.take(), len(privwatch._unread)), ([], 1))
        self.opened(self.su, 1200 * MS, 1201 * MS)
        privwatch.feed(b"", idle_ns=1300 * MS)
        self.assertEqual((self.why(), privwatch.take(), len(privwatch._unread)), ("suid-unverified", [], 0))

    def test_there_was_none(self):
        self.read.return_value = True
        privwatch.feed(b"", idle_ns=1300 * MS)
        f, = privwatch.take()
        self.assertEqual((f["sev"], f["target"]["via"]), ("crit", "connector"))

    def test_it_is_never_read(self):
        self.now += privwatch.UNREAD_NS
        privwatch.feed(b"", idle_ns=self.now)
        f, = privwatch.take()
        self.assertEqual((f["sev"], f["target"]["via"]), ("high", "unseen"))

    def test_the_reader_does_not_sleep_meanwhile(self):
        waits = []
        sock = mock.Mock(settimeout=waits.append, recv=mock.Mock(side_effect=TimeoutError))
        ear = mock.Mock(quiet=mock.Mock(side_effect=lambda s: s))
        with mock.patch.object(cnsilence, "Ear", return_value=ear):
            privwatch._read_loop(sock, None, stop=iter((False, False, True)).__next__)
        self.assertEqual(waits, [privwatch.AWAIT_S])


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

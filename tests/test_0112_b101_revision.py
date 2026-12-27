"""0.1.2 · B101, revisión global: solo cuenta lo que la sesión de la ventana escribió entero (B101-1), lo confirmado
sigue vigilado mientras cuenta (B101-2), y los bajos B101-3 a B101-6. Las dos primeras clases son las pruebas de
concepto de la revisión, al revés: lo que allí se autorizaba aquí no se autoriza.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_0112_b101 as t  # noqa: E402
from arx.modules import gate, opwrites, selfprotect  # noqa: E402

PAYLOAD = "import os; os.system('id > /tmp/x')\n"
TOUCH = 0o1 | 0o100 | 0o400 | 0o4000     # openat de touch: O_WRONLY|O_CREAT|O_NOCTTY|O_NONBLOCK (Linux)


def classify(flags: int) -> str:
    fn = getattr(opwrites, "mode_of", None)
    if fn is not None:
        return fn("open", flags)
    return "write" if (flags & 0o3) in (1, 2) or flags & 0o1000 else "read"


class P1ContentAlreadyThere(t._Tracked):
    """El contenido lo escribió otro antes; la sesión solo lo abre para escribir sin vaciarlo y lo cierra."""

    def test_a_touch_from_the_session_does_not_confirm_what_another_wrote(self):
        self.put(self.script, PAYLOAD)
        self.modes[t.OPERATOR] = classify(TOUCH)
        self.deploy(t.OPERATOR)
        self.assertIsNone(self.authored())

    def test_nor_appending_to_it(self):
        self.put(self.script, PAYLOAD)
        self.modes[t.OPERATOR] = classify(0o1 | 0o100 | 0o2000)   # >>: O_WRONLY|O_CREAT|O_APPEND
        self.deploy(t.OPERATOR)
        self.assertIsNone(self.authored())

    def test_replacing_it_or_a_new_empty_file_does(self):
        self.modes[t.OPERATOR] = classify(0o1 | 0o100 | 0o1000)   # >: O_WRONLY|O_CREAT|O_TRUNC
        self.deploy(t.OPERATOR)
        self.assertEqual(self.authored()["account"], "ana")
        new = os.path.join(self.app, ".x.py.Ab12")
        open(new, "w").close()                                       # mkstemp: O_RDWR|O_CREAT|O_EXCL, vacío al abrir
        self.modes[t.OPERATOR] = classify(0o2 | 0o100 | 0o200)
        self.deploy(t.OPERATOR, path=new)
        self.assertEqual(self.authored(new)["account"], "ana")


class P2ChangeRunAndRestore(t.TheServiceRunsIt):
    """Tras confirmarse, quien pueda escribir el inodo pone su carga, la ejecuta y repone el contenido confirmado."""

    def test_what_was_confirmed_stays_watched_and_a_change_voids_it_for_good(self):
        good = "print('versión 2')\n"
        self.deploy()
        self.assertIsNotNone(self.runs())
        st = os.stat(self.script)
        self.assertIn((st.st_dev, st.st_ino), self.t.inode_fds)    # sigue con su marca
        opwrites.clear()
        self.put(self.script, PAYLOAD)
        self.closes(t.SERVICE)                                       # lo que el núcleo entrega con la marca puesta
        self.put(self.script, good)                                  # la carga repone lo confirmado
        self.assertIsNone(self.runs())
        self.assertNotIn((st.st_dev, st.st_ino), self.t.inode_fds)

    def test_a_write_without_closing_voids_it_too(self):
        self.deploy()
        opwrites.clear()
        efd = os.open(self.script, os.O_RDONLY)
        try:
            self.t.on_close(efd, t.SERVICE, self.now, mask=opwrites.FAN_MODIFY)   # B101-4: truncate(2), un write
        finally:
            os.close(efd)
        self.assertIsNone(self.runs())


class SharedMappingStillOpen(t.TheServiceRunsIt):
    """Revisión de los arreglos (R1, la prueba de concepto al revés): una escritura por un mapeo compartido no da
    eventos hasta soltarlo; con el fichero abierto para escribir por otro, lo confirmado no cuenta."""

    def test_with_someone_else_holding_it_open_for_writing_it_does_not_count(self):
        good = "print('versión 2')\n"
        self.deploy()
        self.assertIsNotNone(self.runs())
        opwrites.clear()
        self.writer_open = True                     # su mapeo: abierto para escribir, sin ningún evento
        self.put(self.script, PAYLOAD)
        self.put(self.script, good)
        self.assertIsNone(self.runs())
        self.writer_open = False                    # aunque después lo suelte: quedó anulado
        opwrites.clear()
        self.assertIsNone(self.runs())
        st = os.stat(self.script)
        self.assertNotIn((st.st_dev, st.st_ino), self.t.inode_fds)


class ReleasedBetweenTheQueueAndTheLease(t.TheServiceRunsIt):
    """N1 (la prueba de concepto de la revisión, al revés): el otro suelta su mapeo entre «la cola está vacía» y la
    lease; su cierre queda en la cola. Se contesta solo con ese cierre ya atendido."""

    def test_a_close_queued_just_before_the_lease_is_handled_before_answering(self):
        good = "print('versión 2')\n"
        self.deploy()
        self.assertIsNotNone(self.runs())
        opwrites.clear()
        self.writer_open = True                    # mapeado con escritura por el servicio
        self.put(self.script, PAYLOAD)
        self.put(self.script, good)
        queue, real = [], self.t.settled

        def kernel_and_loop():
            if queue:                              # en la cola: lo ve quien mire después
                if self.t.lock.locked():           # el bucle del gate aún no lo ha leído
                    return False
                self.closes(queue.pop())           # el bucle lo lee y lo atiende
                return real()
            ok = real()
            if ok and self.writer_open:            # justo después de mirar, el munmap del otro:
                queue.append(t.SERVICE)            # su cierre se encola…
                self.writer_open = False           # …y después deja de estar abierto para escribir
            return ok

        self.t.settled = kernel_and_loop
        self.assertIsNone(self.runs())
        st = os.stat(self.script)
        self.assertNotIn((st.st_dev, st.st_ino), self.t.authored)


class TheSessionRewritingIt(t._Tracked):
    def test_a_question_while_the_session_rewrites_it_keeps_its_open_pending(self):
        """N2: la lease no se concede porque la propia sesión lo tiene abierto; lo confirmado de antes deja de contar,
        y lo que ahora escribe la sesión se confirma al cerrarlo."""
        self.deploy()
        self.opens(t.OPERATOR)                     # lo vuelve a desplegar
        self.writer_open = True
        self.assertIsNone(self.authored())
        self.assertEqual(len(self.t.pending), 1)
        self.writer_open = False
        self.closes(t.OPERATOR)
        self.t.drained()
        self.assertEqual(self.authored()["account"], "ana")


class TheLowOnes(t._Tracked):
    def test_writes_of_the_session_itself_do_not_void_its_own_deployment(self):
        self.opens(t.OPERATOR)
        efd = os.open(self.script, os.O_RDONLY)
        try:
            self.t.on_close(efd, t.OPERATOR, self.now, mask=opwrites.FAN_MODIFY)
            self.t.on_close(efd, t.SERVICE, self.now, mask=opwrites.FAN_MODIFY)   # otro, mientras: lo anula
        finally:
            os.close(efd)
        self.closes(t.OPERATOR)
        self.t.drained()
        self.assertIsNone(self.authored())

    def test_it_is_answered_only_with_the_queue_read_and_handled(self):
        self.deploy()
        self.t.busy = True                       # un lote leído sin atender (quizá una escritura en ese inodo)
        with mock.patch.object(opwrites, "CANDIDATE_WAIT_S", 0.05):
            self.assertIsNone(self.authored())
        self.t.busy = False
        self.assertIsNotNone(self.authored())

    def test_what_was_confirmed_lets_go_of_its_mark_when_it_expires(self):
        self.deploy()
        self.assertTrue(self.t.inode_fds)
        with mock.patch.object(opwrites, "script_dirs", lambda *a, **k: []):
            self.t.sync(self.now + opwrites.KEEP_S + 5)
        self.assertEqual((dict(self.t.authored), self.t.inode_fds), ({}, {}))

    def test_windows_go_by_the_clock_since_boot(self):
        b = 1000.0
        self.keeper.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "since": self.now - 10,
                                "until": self.now + 300, "b_since": b - 10, "b_until": b + 300}]
        with mock.patch.object(opwrites, "boot_now", lambda: b + 301):    # la hora del sistema no cuenta
            self.deploy()
        self.assertIsNone(self.authored())
        self.t.not_session.clear()               # lo que hace sync() al abrirse una ventana
        with mock.patch.object(opwrites, "boot_now", lambda: b):
            self.deploy()
        self.assertEqual(self.authored()["account"], "ana")

    def test_empty_when_opened_is_checked_again_with_the_mark_in_place(self):
        self.modes[t.OPERATOR] = "write"            # sin O_TRUNC: solo cuenta si estaba vacío
        efd = os.open(self.script, os.O_RDONLY)
        try:
            empty_then = types.SimpleNamespace(st_mode=os.fstat(efd).st_mode, st_dev=os.fstat(efd).st_dev,
                                               st_ino=os.fstat(efd).st_ino, st_size=0)
            self.t.on_open(efd, t.OPERATOR, self.now, self.proc, st=empty_then)   # ya no lo está al marcarlo
        finally:
            os.close(efd)
        self.assertEqual(self.t.pending, {})
        self.assertEqual(self.t.inode_fds, {})

    def test_the_marks_stay_within_the_limit_of_descriptors(self):
        import resource
        with mock.patch.object(resource, "getrlimit", lambda what: (300, 4096)):
            self.assertEqual(opwrites.fd_cap(), 44)
        self.assertIn("LimitNOFILE=8192", gate.unit_text("/usr/bin/arx"))

    def test_busy_is_cleared_even_if_something_escapes_the_batch(self):
        import struct
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        ev = struct.pack("=IBBHQii", 24, gate.FANOTIFY_METADATA_VERSION, 0, 24, gate.FAN_MODIFY, 987654, 4242)
        os.write(w, ev)
        g = gate.Gate.__new__(gate.Gate)
        g.fd, g.dirwatch_fd, g.bait_fd, g.wake_fd, g.pid = r, -1, -1, -1, os.getpid()
        g.counts, g.pending_since, g.readers, g.stopped_pids = __import__("collections").Counter(), 0.0, {}, set()
        g.authorship = types.SimpleNamespace(busy=False, candidates={}, on_close=lambda *a, **k: None)
        g.own = gate.gateown.Own(g, gate.parse, gate.PERM_EVENTS)
        with self.assertRaises(OSError):         # el descriptor del evento no existe: os.close falla
            g.loop_once()
        self.assertFalse(g.authorship.busy)

    def test_the_watchdog_sees_what_a_close_reads(self):
        g = gate.Gate.__new__(gate.Gate)
        g.counts, g.pending_since = __import__("collections").Counter(), 0.0
        seen = []
        g.authorship = types.SimpleNamespace(on_close=lambda efd, pid, mask=0: seen.append(g.pending_since))
        g._script_closed(3, t.SERVICE, opwrites.FAN_CLOSE_WRITE)
        self.assertGreater(seen[0], 0)
        self.assertEqual(g.pending_since, 0.0)


class TheSessionOfWhoAsks(unittest.TestCase):
    def test_it_is_read_with_the_process_taken_when_the_connection_was_accepted(self):
        with mock.patch.object(opwrites, "audit_ids", lambda pid, proc="/proc": (1000, 7)), \
                mock.patch("signal.pidfd_send_signal", side_effect=ProcessLookupError(), create=True):
            self.assertIsNone(selfprotect._session_of(4242, pidfd=9))        # ese proceso ya no está
        with mock.patch.object(opwrites, "audit_ids", lambda pid, proc="/proc": (1000, 7)), \
                mock.patch("signal.pidfd_send_signal", lambda fd, sig: None, create=True):
            self.assertEqual(selfprotect._session_of(4242, pidfd=9), (1000, 7))

    def test_a_window_carries_the_clock_since_boot_and_closing_it_ends_it(self):
        k = types.SimpleNamespace(unlocked_until=0.0, last_window=0.0, sg=None, word=None, events=[],
                                  lock=mock.MagicMock(), windows=[], on_window=None, _core_window=lambda: None)
        until = time.time() + 300
        with mock.patch.object(selfprotect, "_session_of", lambda pid, pidfd=None: (1000, 7)), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                mock.patch.object(opwrites, "boot_now", lambda: 50.0):
            selfprotect.Keeper._unlock_until(k, until, 4242, "unlock", account="ana")
            w = k.windows[0]
            self.assertEqual(w["b_since"], 50.0)
            self.assertAlmostEqual(w["b_until"], 350.0, delta=2)
        with mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                mock.patch.object(opwrites, "boot_now", lambda: 60.0):
            selfprotect.Keeper._unlock_until(k, 0.0, 4242, "lock")
        self.assertEqual(k.windows[0]["b_until"], 60.0)


if __name__ == "__main__":
    unittest.main()

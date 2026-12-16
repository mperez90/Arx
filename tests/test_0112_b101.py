"""0.1.2 · B101 y el operador con cuenta: un script recién escrito que ningún paquete instaló, ejecutado por un servicio,
se para; salvo si lo escribió una persona de Arx con la ventana de su cuenta abierta y desde la sesión que la abrió
(opwrites: el escritor lo dice el kernel, la ventana y su sesión las guarda el gate).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import kinds  # noqa: E402
from arx.modules import execwatch, opwrites, profile, selfprotect  # noqa: E402


def fake_proc(root: str, pid: int, loginuid, sessionid) -> None:
    os.makedirs(os.path.join(root, str(pid)), exist_ok=True)
    for name, v in (("loginuid", loginuid), ("sessionid", sessionid)):
        with open(os.path.join(root, str(pid), name), "w") as f:
            f.write(f"{v}\n")


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = os.path.join(self.tmp, "proc")
        opwrites.clear()
        self.addCleanup(opwrites.clear)
        self.now = time.time()
        # la ventana de la cuenta «ana», abierta desde la sesión 7 de la persona 1000
        self.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "since": self.now - 10, "until": self.now + 300}]
        p = mock.patch.object(selfprotect, "ask_gate", lambda req: {"ok": True, "windows": self.windows})
        p.start()
        self.addCleanup(p.stop)
        fake_proc(self.proc, 4242, 1000, 7)        # la sesión que abrió la ventana
        fake_proc(self.proc, 5151, 1000, 9)        # la misma persona, otra sesión
        fake_proc(self.proc, 6161, 4294967295, 4294967295)   # un servicio: sin inicio de sesión
        self.script = os.path.join(self.tmp, "app.py")
        with open(self.script, "w") as f:
            f.write("print('hola')\n")
        os.utime(self.script, (self.now - 1, self.now - 1))

    def write(self, pid, at=None):
        opwrites.note_write(pid, self.script, now=self.now if at is None else at, proc=self.proc)


class WhoWroteIt(_Base):
    def test_written_from_the_session_that_opened_the_window_counts(self):
        self.write(4242)
        rec = opwrites.authorized(self.script, now=self.now + 30)
        self.assertEqual((rec["account"], rec["loginuid"], rec["ses"]), ("ana", 1000, 7))

    def test_without_a_window_it_does_not(self):
        self.windows = []
        self.write(4242)
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))

    def test_a_window_opened_by_a_word_without_an_account_does_not(self):
        self.windows = [{**self.windows[0], "account": None}]
        self.write(4242)
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))

    def test_written_after_the_window_closed_does_not_count(self):
        self.windows = [{**self.windows[0], "until": self.now - 1}]   # caducada (o cerrada) antes de escribir
        self.write(4242)
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))

    def test_written_before_the_window_opened_does_not_count(self):
        self.windows = [{**self.windows[0], "since": self.now + 5}]
        self.write(4242)
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))

    def test_the_window_closing_later_does_not_take_back_what_was_written_in_it(self):
        self.write(4242)
        self.windows = [{**self.windows[0], "until": self.now + 20}]
        self.assertIsNotNone(opwrites.authorized(self.script, now=self.now + 60))

    def test_another_session_or_a_service_does_not_count(self):
        for pid in (5151, 6161, 999999):
            opwrites.clear()
            self.write(pid)
            self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30), pid)

    def test_a_later_write_by_anyone_else_takes_it_back(self):
        self.write(4242)
        self.write(6161, at=self.now + 5)
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))
        opwrites.clear()
        self.write(4242)
        self.write(5151, at=self.now + 5)   # otra sesión: lo último ya no es de la ventana
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))

    def test_a_change_of_content_that_was_not_seen_takes_it_back(self):
        self.write(4242)
        os.utime(self.script, (self.now + 20, self.now + 20))
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))

    def test_it_lasts_what_recently_written_lasts(self):
        self.write(4242)
        self.assertGreaterEqual(opwrites.KEEP_S, execwatch.FRESH_SCRIPT_S)
        self.assertIsNone(opwrites.authorized(self.script, now=self.now + opwrites.KEEP_S + 1))

    def test_a_writer_that_already_ended_counts_by_the_session_of_its_exec(self):
        from arx.modules import execfanwatch
        with mock.patch.object(execfanwatch, "session_of", lambda pid: (1000, 7) if pid == 7777 else None):
            self.write(7777)          # ya no está en /proc: un cp que terminó antes de leer el aviso
            self.assertEqual(opwrites.authorized(self.script, now=self.now + 30)["account"], "ana")
            opwrites.clear()
            # un proceso vivo sin inicio de sesión no toma la sesión de otro exec anterior con el mismo número
            with mock.patch.object(execfanwatch, "session_of", lambda pid: (1000, 7)):
                self.write(6161)
            self.assertIsNone(opwrites.authorized(self.script, now=self.now + 30))

    def test_the_exec_watch_names_the_session_from_its_cgroup(self):
        from arx.modules import execfanwatch
        m = execfanwatch._SESSION_SCOPE_RE.match("user.slice/user-501.slice/session-6.scope")
        self.assertEqual((m.group(1), m.group(2)), ("501", "6"))
        self.assertIsNone(execfanwatch._SESSION_SCOPE_RE.match("system.slice/nginx.service"))
        execfanwatch._sessions[31337] = (time.monotonic(), 501, 6)
        self.addCleanup(execfanwatch._sessions.pop, 31337, None)
        self.assertEqual(execfanwatch.session_of(31337), (501, 6))
        execfanwatch._sessions[31337] = (time.monotonic() - execfanwatch.SESSION_TTL_S - 1, 501, 6)
        self.assertIsNone(execfanwatch.session_of(31337))

    def test_who_each_writer_is_is_read_once_for_many_writes(self):
        real = opwrites._read_identity
        calls = []
        with mock.patch.object(opwrites, "_read_identity",
                               lambda pid, proc="/proc": calls.append(pid) or real(pid, proc)):
            for i in range(50):
                opwrites.note_write(6161, f"/var/log/x{i}", now=self.now + i * 0.01, proc=self.proc)
        self.assertEqual(calls, [6161])


class TheGateKeepsWhoOpenedIt(unittest.TestCase):
    def keeper(self):
        return types.SimpleNamespace(unlocked_until=0.0, last_window=0.0, sg=None, word=None, events=[],
                                     lock=mock.MagicMock(), windows=[])

    def test_an_account_window_records_its_session_and_closing_it_ends_it(self):
        k = self.keeper()
        until = time.time() + 300
        with mock.patch.object(selfprotect, "_session_of", lambda pid: (1000, 7)), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}):
            selfprotect.Keeper._unlock_until(k, until, 4242, "unlock", account="ana")
            self.assertEqual(len(k.windows), 1)
            w = k.windows[0]
            self.assertEqual((w["account"], w["loginuid"], w["ses"], w["until"]), ("ana", 1000, 7, until))
            selfprotect.Keeper._unlock_until(k, 0.0, 4242, "lock")
            self.assertLessEqual(k.windows[0]["until"], time.time())   # cerrada ahora
            selfprotect.Keeper._unlock_until(k, until, 4242, "unlock")          # la palabra, sin cuenta: no se anota
            self.assertEqual(len(k.windows), 1)
        with mock.patch.object(selfprotect, "_session_of", lambda pid: None), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}):
            selfprotect.Keeper._unlock_until(k, until, 4242, "unlock", account="ana")   # sin sesión de inicio
            self.assertEqual(len(k.windows), 1)
        self.assertLessEqual(len(k.windows), selfprotect.WINDOWS_KEPT)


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
                mock.patch.object(execwatch, "script_root", lambda pid: "/"), \
                mock.patch.object(opwrites, "authorized", authorized):
            ev = self.ev()
            return execwatch.writable_script(ev), ev

    def test_written_by_the_operator_with_the_window_it_is_not_stopped(self):
        rec = {"at": 1.0, "account": "ana", "loginuid": 1000, "ses": 7}
        got, ev = self.run_with(lambda path, now=None, root="": rec if path == "/opt/app/x.py" else None)
        self.assertIsNone(got)
        self.assertEqual(ev["script_authorized"]["account"], "ana")
        self.assertNotIn("script_fresh", ev)

    def test_without_the_window_it_is_stopped_as_before(self):
        got, ev = self.run_with(lambda path, now=None, root="": None)
        self.assertEqual(got, "/opt/app/x.py")
        self.assertEqual(ev["script_fresh"], 120)
        self.assertNotIn("script_authorized", ev)

    def test_the_incident_says_how_to_authorize_it(self):
        ev = {**self.ev(), "start": 1, "script": "/opt/app/x.py", "script_fresh": 120}
        f = profile._exec_finding(ev, "tmp_script")
        self.assertEqual((f["kind"], f["sev"]), ("unexpected_exec", "high"))
        self.assertIn("arx accept", f["detail"])
        self.assertIn("arx protect unlock", f["detail"])

    def test_what_is_allowed_is_logged_with_who(self):
        from arx.modules import response
        seen = []
        ev = {**self.ev(), "script_authorized": {"account": "ana", "loginuid": 1000, "ses": 7, "script": "/opt/app/x.py",
                                                 "age": 120}}
        with mock.patch.object(response, "record", seen.append):
            profile._note_authorized_script(ev)
        self.assertEqual(seen[0]["kind"], "script_authorized")
        self.assertTrue(kinds.known("script_authorized"))
        self.assertIn("ana", seen[0]["detail"])
        self.assertEqual(seen[0]["target"]["session"], 7)


if __name__ == "__main__":
    unittest.main()

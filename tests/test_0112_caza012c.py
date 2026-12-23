"""0.1.2 · rev-caza-012c: el programa yara juzga los bytes que leyó Arx, por descriptor, en una sola pasada y sin
privilegios (Y1); en la consola, un código que no vale espera lo mismo que una clave que no vale, por el mismo turno
(P1).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts  # noqa: E402
from arx.console import auth as cauth  # noqa: E402
from arx.modules import sandbox, yara  # noqa: E402
from test_0112_cuentas_consola import CPW  # noqa: E402
from test_0112_cuentas_rev_consola import _Auth  # noqa: E402


class SystemYara(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.rules = []
        for name in ("a.yar", "b.yar"):
            path = os.path.join(self.d, name)
            with open(path, "w") as f:
                f.write("rule r { condition: true }\n")
            self.rules.append(path)
        self.made: list[tuple[str, bytes, int]] = []

    def memfd(self, name, data):
        fd, path = tempfile.mkstemp(dir=self.d)
        os.write(fd, data)
        os.lseek(fd, 0, os.SEEK_SET)
        self.made.append((name, data, fd))
        return fd

    def run_with(self, result, euid=0):
        seen = {}

        def run(argv, **kw):
            seen.update(argv=argv, kw=kw)
            if isinstance(result, BaseException):
                raise result
            return result
        with mock.patch.object(yara.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara, "files", lambda: list(self.rules)), \
                mock.patch.object(yara.os, "memfd_create", create=True), \
                mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: euid), \
                mock.patch.object(yara, "_memfd", self.memfd), \
                mock.patch.object(yara.runcmd, "run", run):
            return yara._system_yara(b"lo que leyo Arx"), seen

    def test_y1_yara_judges_the_bytes_arx_read_by_descriptor_in_one_run_without_privileges(self):
        out = SimpleNamespace(returncode=0, stdout="n1:r /proc/self/fd/9\n")
        with mock.patch.object(yara, "_LIBC", []):
            hits, seen = self.run_with(out)
            self.assertTrue(yara._LIBC)                                         # la libc, cargada en el padre
        argv, kw = seen["argv"], seen["kw"]
        target = self.made[-1]
        self.assertEqual(target[:2], ("arx-yara-target", b"lo que leyo Arx"))   # los bytes que leyó Arx…
        self.assertEqual(argv[-1], f"/proc/self/fd/{target[2]}")               # …por su descriptor, no la ruta
        self.assertEqual(argv[3:5], [f"n0:/proc/self/fd/{self.made[0][2]}", f"n1:/proc/self/fd/{self.made[1][2]}"])
        self.assertIn("--print-namespace", argv)
        self.assertEqual(set(kw["pass_fds"]), {m[2] for m in self.made})
        self.assertIs(kw["preexec_fn"], yara._unprivileged)                    # sin privilegios ni red
        self.assertEqual(kw["timeout"], yara.YARA_TIMEOUT_S)                    # un solo plazo para todas
        self.assertEqual(hits, [{"rule": "yara:r", "sev": "malicious", "why": "regla YARA r (b.yar)"}])
        self.assertEqual(yara.last()["engine"], "system")
        for _n, _d, fd in self.made:                                            # los descriptores, cerrados
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_y1_without_root_or_when_it_cannot_drop_privileges_the_own_engine_judges_and_says_so(self):
        hits, seen = self.run_with(SimpleNamespace(returncode=0, stdout=""), euid=1000)
        self.assertIsNone(hits)
        self.assertEqual(seen, {})                                              # ni se lanza
        self.assertIn("no se pudo ejecutar sin privilegios", yara.last_text())
        hits, _seen = self.run_with(SimpleNamespace(returncode=97, stdout=""))
        self.assertIsNone(hits)
        self.assertIn("motor propio", yara.last_text())
        self.assertIn("no se pudo ejecutar sin privilegios", yara.last_text())   # el hijo no pudo dejar de ser root
        hits, _seen = self.run_with(subprocess.TimeoutExpired(["yara"], 30))
        self.assertIsNone(hits)
        self.assertIn("plazo", yara.last_text())

    def test_y1_arx_scan_says_who_judged_the_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            sandbox.render({"path": "/x", "ok": True, "verdict": "clean", "hits": [], "reasons": [], "size": 1,
                            "type": "data", "entropy": 0.0, "sha256": "0" * 64, "strings": [], "truncated": False, "shebang": None,
                            "yara": "el motor propio de Arx (el programa yara falló)"})
        self.assertIn("YARA       el motor propio de Arx (el programa yara falló)", buf.getvalue())

    def test_y1_the_unprivileged_child_runs_nothing_if_it_cannot_leave_root(self):
        libc = mock.Mock()
        libc.unshare.return_value = -1                                          # sin espacio de red propio
        for loaded in ([libc], []):                                             # o sin la libc del padre
            with mock.patch.object(yara, "_LIBC", loaded), mock.patch("ctypes.CDLL", side_effect=AssertionError), \
                    mock.patch.object(yara.os, "_exit", side_effect=SystemExit) as ex:
                with self.assertRaises(SystemExit):
                    yara._unprivileged()                                        # el hijo no carga nada
            ex.assert_called_with(97)

    def test_y1_the_child_limits_cpu_memory_and_files_but_not_the_processes_of_a_shared_uid(self):
        libc = mock.Mock()
        libc.unshare.return_value = 0
        libc.prctl.return_value = 0
        set_ = []
        with mock.patch.object(yara, "_LIBC", [libc]), \
                mock.patch.object(yara.resource, "setrlimit", lambda lim, v: set_.append(lim)), \
                mock.patch.object(yara.os, "setgroups", lambda g: None), \
                mock.patch.object(yara.os, "setresgid", lambda *a: None, create=True), \
                mock.patch.object(yara.os, "setresuid", lambda *a: None, create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: yara.NOBODY), \
                mock.patch.object(yara.os, "getuid", lambda: yara.NOBODY), \
                mock.patch.object(yara.os, "_exit", side_effect=AssertionError):
            yara._unprivileged()
        import resource
        self.assertEqual(set(set_), {resource.RLIMIT_CPU, resource.RLIMIT_AS, resource.RLIMIT_FSIZE,
                                     resource.RLIMIT_CORE})
        self.assertNotIn(resource.RLIMIT_NPROC, set_)                          # cuenta los de nobody de todo el sistema
        libc.prctl.assert_called_with(38, 1, 0, 0, 0)


class SameWait(_Auth):
    def test_p1_a_bad_code_waits_what_scrypt_takes_and_both_take_the_same_turn(self):
        waits = []
        real_sleep = cauth.time.sleep
        with mock.patch.object(cauth.time, "sleep", lambda s: waits.append(s)), \
                mock.patch.object(cauth, "_cost", [0.37]):
            self.assertEqual(self.a.login_password(CPW, "000000", ip="203.0.113.9"), "bad")
        self.assertEqual(waits, [0.37])                                         # lo que tarda scrypt aquí
        cauth.time.sleep = real_sleep
        calls = []
        real = accounts.verify_pw
        with mock.patch.object(accounts, "verify_pw", lambda pw, st: calls.append(1) or real(pw, st)):
            self.assertEqual(self.a.login_password(CPW, "000000", ip="203.0.113.10"), "bad")
        self.assertEqual(calls, [])                                             # sin el código, scrypt no se paga

    def test_p1_when_the_turn_is_taken_both_say_wait_and_nobody_stays_waiting(self):
        self.assertTrue(cauth._SCRYPT.acquire(timeout=1))
        try:
            with mock.patch.object(cauth, "SLOT_WAIT_S", 0.05):
                t0 = __import__("time").monotonic()
                self.assertEqual(self.a.login_password(CPW, "000000", ip="203.0.113.11"), "wait")
                self.assertEqual(self.a.login_password("otra clave larga", self.code(), ip="203.0.113.12"), "wait")
                self.assertLess(__import__("time").monotonic() - t0, 1.0)        # nadie se queda esperando
        finally:
            cauth._SCRYPT.release()

    def test_p1_a_good_code_with_the_right_key_still_logs_in(self):
        got = self.a.login_password(CPW, self.code())
        self.assertIsInstance(got, tuple)


if __name__ == "__main__":
    unittest.main()

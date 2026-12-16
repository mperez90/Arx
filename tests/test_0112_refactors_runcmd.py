"""0.1.2 · refactors (05-B, R5): Arx lanza los programas por runcmd.run, siempre con plazo; lo que vive más que una
llamada usa Popen en una lista cerrada de sitios; y la barrera de procesos del gate sigue parando todo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import maintenance, selfprofile  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")

# lo que lanza sin pasar por runcmd.run, y por qué (fichero relativo a src/arx → llamadas permitidas)
DIRECT = {
    "runcmd.py": {"subprocess.run", "maintenance.run"},       # el propio lanzador
    "modules/maintenance.py": {"subprocess.Popen"},           # el scope de mantenimiento, con su propio Popen
    "modules/fsworker.py": {"subprocess.Popen"},              # el trabajador de E/S con plazo, con tuberías
    "modules/sensors.py": {"subprocess.Popen"},               # el seguidor del journal (vive lo que el guardián)
    "modules/vaccines.py": {"subprocess.Popen"},              # el hijo con límites que mide una regla
    "modules/bootlock.py": {"subprocess.Popen"},              # zstd en flujo: se lee la cola sin cargarlo entero
    "modules/trust.py": {"maintenance.Popen"},                # dpkg-deb en flujo, sin cargar el paquete en memoria
    "modules/landlock.py": {"os.fork", "os.execv"},           # el lanzador que se confina antes de ejecutar
    "modules/upgrade_permit.py": {"os.fork"},                 # el aviso en segundo plano
}
# sitios que pasan timeout=runcmd.FOREVER (ninguno: todo lanzamiento tiene plazo)
FOREVER_SITES: set[str] = set()
LAUNCHERS = {("subprocess", a) for a in ("run", "Popen", "call", "check_call", "check_output", "getoutput",
                                         "getstatusoutput")} | {("maintenance", "run"), ("maintenance", "Popen")} | \
    {("os", a) for a in ("system", "popen", "posix_spawn", "posix_spawnp", "fork", "forkpty", "execv", "execve",
                         "execvp", "execvpe", "execl", "execle", "execlp", "execlpe")}


def _trees():
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            yield os.path.relpath(path, SRC).replace(os.sep, "/"), ast.parse(f.read())


def _qual(parents, node) -> str:
    names, cur = [], node
    while cur in parents:
        cur = parents[cur]
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(cur.name)
    return ".".join(reversed(names))


class Done:
    returncode, stdout, stderr = 0, " salida \n", ""


class Run(unittest.TestCase):
    def test_it_is_subprocess_run_with_the_same_arguments(self):
        seen = []
        with mock.patch.object(subprocess, "run", lambda argv, **kw: seen.append((argv, kw)) or Done()):
            runcmd.run(["nft", "list", "ruleset"], timeout=15, capture_output=True, text=True, env={"A": "1"})
            runcmd.run(["qrencode"], timeout=runcmd.FOREVER, check=False)
        self.assertEqual(seen[0], (["nft", "list", "ruleset"],
                                   {"capture_output": True, "text": True, "env": {"A": "1"}, "timeout": 15}))
        self.assertEqual(seen[1], (["qrencode"], {"check": False}))   # sin plazo: subprocess.run no recibe timeout

    def test_the_deadline_is_mandatory_and_by_name(self):
        with self.assertRaises(TypeError):
            runcmd.run(["true"])
        with self.assertRaises(TypeError):
            runcmd.run(["true"], 5)

    def test_through_the_maintenance_scope(self):
        seen = []
        with mock.patch.object(maintenance, "run", lambda argv, **kw: seen.append((argv, kw)) or Done()), \
                mock.patch.object(subprocess, "run", side_effect=AssertionError("directo")):
            runcmd.run(["dpkg-query", "-W"], timeout=30, via="maintenance", capture_output=True)
        self.assertEqual(seen, [(["dpkg-query", "-W"], {"capture_output": True, "timeout": 30})])
        with self.assertRaises(ValueError):
            runcmd.run(["true"], timeout=1, via="otra")

    def test_the_exceptions_are_those_of_subprocess(self):
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 1)):
            with self.assertRaises(subprocess.TimeoutExpired):
                runcmd.run(["x"], timeout=1)

    def test_output(self):
        with mock.patch.object(subprocess, "run", lambda argv, **kw: Done()):
            self.assertEqual(runcmd.output(["x"], timeout=1), " salida \n")
            self.assertEqual(runcmd.output(["x"], timeout=1, strip=True), "salida")

        class Bad(Done):
            returncode = 1
        with mock.patch.object(subprocess, "run", lambda argv, **kw: Bad()):
            self.assertIsNone(runcmd.output(["x"], timeout=1))
        for exc in (FileNotFoundError(2, "no"), subprocess.TimeoutExpired(["x"], 1), PermissionError(1, "no")):
            with mock.patch.object(subprocess, "run", side_effect=exc):
                self.assertIsNone(runcmd.output(["x"], timeout=1))
        self.assertIsNone(runcmd.output(["no-such-program-arx-test"], timeout=1, need_binary=True))

    def test_a_real_program(self):
        r = runcmd.run([sys.executable, "-c", "print('ok')"], timeout=30, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "ok"))
        with self.assertRaises(subprocess.TimeoutExpired):
            runcmd.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)


class TheGateStillRunsNothing(unittest.TestCase):
    """En el gate, runcmd.run no es un camino aparte: la barrera lo para y el diario nombra a quien llamó."""

    def test_refused_and_the_caller_is_named(self):
        code = (
            "import sys; sys.path.insert(0, sys.argv[1])\n"
            "from arx.modules import gate\n"
            "from arx import runcmd\n"
            "gate._forbid_processes()\n"
            "def quien_lanza():\n"
            "    return runcmd.run(['true'], timeout=5)\n"
            "try:\n"
            "    quien_lanza()\n"
            "except PermissionError:\n"
            "    print('NEGADO')\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith("ARX_")}
        env["ARX_LANG"] = "en"
        r = subprocess.run([sys.executable, "-I", "-c", code, os.path.join(SRC, "..")], capture_output=True,
                           text=True, timeout=120, env=env)
        self.assertIn("NEGADO", r.stdout, r.stderr)
        line = next((ln for ln in r.stdout.splitlines() if "never runs processes" in ln), "")
        self.assertIn("<string>", line)            # el sitio que llamó (el código de la prueba)…
        self.assertNotIn("runcmd.py", line)        # …no el lanzador


class ProfileNamesTheCaller(unittest.TestCase):
    def test_runcmd_is_a_wrapper_for_arx_profile(self):
        busy = threading.Event()

        def worker_runcmd():
            while not busy.is_set():
                runcmd.run([sys.executable, "-c", "pass"], timeout=30)
                time.sleep(0.05)
        t = threading.Thread(target=worker_runcmd, name="arx-test-runcmd", daemon=True)
        t.start()
        try:
            report = selfprofile.measure(1, hz=20)
        finally:
            busy.set()
            t.join(5)
        self.assertIn("from test_0112_refactors_runcmd.py:worker_runcmd", report)


class EveryLaunchHasADeadline(unittest.TestCase):
    """R5c: los cinco sitios que no tenían plazo lo tienen, y lo que pasa si se vence."""

    def setUp(self):
        self.calls = []

        def hung(argv, **kw):
            self.calls.append((list(argv), kw.get("timeout")))
            raise subprocess.TimeoutExpired(argv, kw.get("timeout") or 0)
        p = mock.patch.object(runcmd, "run", hung)
        p.start()
        self.addCleanup(p.stop)

    def test_the_authenticator_qr_is_optional(self):
        import io

        from arx import accounts_cli

        class Tty(io.StringIO):
            def isatty(self):
                return True
        out = Tty()
        with mock.patch.object(accounts_cli.shutil, "which", lambda name: f"/usr/bin/{name}"), \
                mock.patch("sys.stdout", new=out):
            accounts_cli.show_totp("ana", "JBSWY3DPEHPK3PXP")
        self.assertEqual(self.calls, [(["qrencode", "-t", "ANSIUTF8", self.calls[0][0][3]], 10)])
        self.assertIn("JBSW Y3DP EHPK 3PXP", out.getvalue())   # la clave sale igual

    def test_profile_says_systemd_did_not_answer(self):
        import contextlib
        import io
        out = io.StringIO()
        with mock.patch.object(selfprofile.os, "geteuid", lambda: 0), contextlib.redirect_stdout(out):
            self.assertEqual(selfprofile.run_cli(5, wait=False), 1)
        self.assertEqual(self.calls, [(["systemctl", "is-active", "--quiet", "arx"], 15)])
        self.assertIn("systemctl no respondió en 15 s", out.getvalue())

    def test_the_witness_user_creation_fails_cleanly(self):
        import contextlib
        import io

        from arx.modules import witness_server
        out = io.StringIO()
        with mock.patch.object(witness_server.sys, "platform", "linux"), \
                mock.patch.object(witness_server.os, "geteuid", lambda: 0), contextlib.redirect_stdout(out):
            self.assertEqual(witness_server.install("127.0.0.1:8443"), 1)
        self.assertEqual(self.calls, [(["id", "-u", witness_server.USER], 30)])
        self.assertIn("TimeoutExpired", out.getvalue())


class EveryLaunchGoesThroughRuncmd(unittest.TestCase):
    def test_direct_launches_only_where_listed(self):
        bad, seen = [], 0
        for name, tree in _trees():
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)):
                    continue
                key = (node.func.value.id, node.func.attr)
                if key in LAUNCHERS:
                    seen += 1
                    if f"{key[0]}.{key[1]}" not in DIRECT.get(name, set()):
                        bad.append(f"{name}:{node.lineno} {key[0]}.{key[1]}")
        self.assertGreater(seen, 5)
        self.assertEqual(bad, [])

    def test_every_runcmd_call_has_a_deadline(self):
        missing, forever, calls = [], [], 0
        for name, tree in _trees():
            parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "runcmd"
                        and node.func.attr in ("run", "output")):
                    continue
                calls += 1
                kws = {k.arg: k.value for k in node.keywords}
                if "timeout" not in kws:
                    missing.append(f"{name}:{node.lineno}")
                elif ast.unparse(kws["timeout"]) == "runcmd.FOREVER":
                    forever.append(f"{name}:{_qual(parents, node)}")
        self.assertGreater(calls, 150)
        self.assertEqual(missing, [])
        self.assertEqual(set(forever), FOREVER_SITES)


if __name__ == "__main__":
    unittest.main()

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
    "modules/gate.py": {"subprocess.Popen"},                  # la barrera de procesos del gate (Popen._execute_child)
    "modules/selfprofile.py": {"subprocess.Popen"},           # arx profile cuenta lo que se lanza (Popen.__init__)
}
LAUNCHERS = {("subprocess", a) for a in ("run", "Popen", "call", "check_call", "check_output", "getoutput",
                                         "getstatusoutput")} | {("maintenance", "run"), ("maintenance", "Popen")} | \
    {("os", a) for a in ("system", "popen", "posix_spawn", "posix_spawnp", "fork", "forkpty", "execv", "execve",
                         "execvp", "execvpe", "execl", "execle", "execlp", "execlpe")}


def _trees():
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            yield os.path.relpath(path, SRC).replace(os.sep, "/"), ast.parse(f.read())


class Done:
    returncode, stdout, stderr = 0, " salida \n", ""


class Run(unittest.TestCase):
    def test_it_is_subprocess_run_with_the_same_arguments(self):
        seen = []
        with mock.patch.object(subprocess, "run", lambda argv, **kw: seen.append((argv, kw)) or Done()):
            runcmd.run(["/usr/sbin/nft", "list", "ruleset"], timeout=15, capture_output=True, text=True,
                       env={"A": "1"})
        self.assertEqual(seen, [(["/usr/sbin/nft", "list", "ruleset"],
                                 {"capture_output": True, "text": True, "env": {"A": "1"}, "timeout": 15})])
        # un nombre sin ruta: el mismo argv, lanzado por su ruta del sistema y con el PATH fijo (y lo demás del env dado)
        seen.clear()
        with mock.patch.object(subprocess, "run", lambda argv, **kw: seen.append((argv, kw)) or Done()), \
                mock.patch.object(runcmd, "tool", lambda name: f"/usr/sbin/{name}"):
            runcmd.run(["nft", "list", "ruleset"], timeout=15, capture_output=True, text=True, env={"A": "1"})
        self.assertEqual(seen, [(["nft", "list", "ruleset"],
                                 {"capture_output": True, "text": True, "timeout": 15, "executable": "/usr/sbin/nft",
                                  "env": {"A": "1", "PATH": runcmd.SYSTEM_PATH}})])

    def test_the_deadline_is_mandatory_by_name_and_a_number(self):
        with mock.patch.object(subprocess, "run", side_effect=AssertionError("lanzado")):
            with self.assertRaises(TypeError):
                runcmd.run(["true"])
            with self.assertRaises(TypeError):
                runcmd.run(["true"], 5)
            with self.assertRaises(TypeError):
                runcmd.run(["true"], timeout=None)
        self.assertFalse(hasattr(runcmd, "FOREVER"))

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
        seen = []
        with mock.patch.object(subprocess, "run", lambda argv, **kw: seen.append(kw) or Done()):
            runcmd.output(["x"], timeout=3, via="direct")
        self.assertEqual(seen, [{"capture_output": True, "text": True, "errors": "replace", "timeout": 3,
                                 "executable": "/usr/sbin/x", "env": {"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C"}}])

    def test_output_of_a_program_that_is_not_utf8(self):
        code = "import sys; sys.stdout.buffer.write(bytes([97, 255, 98]))"
        self.assertEqual(runcmd.output([sys.executable, "-c", code], timeout=30), "a\ufffdb")

    def test_a_real_program(self):
        r = runcmd.run([sys.executable, "-c", "print('ok')"], timeout=30, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "ok"))
        with self.assertRaises(subprocess.TimeoutExpired):
            runcmd.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)


class SystemProgramsComeFromTheSystem(unittest.TestCase):
    """Revisión de 0.1.3 F1: un programa del sistema nombrado sin ruta (sudo, nft, systemctl…) se busca solo en
    SYSTEM_PATH y se lanza con un entorno mínimo. Un `sudo` puesto delante en el PATH del proceso (en el servicio,
    /usr/local/sbin va primero; en Debian, /usr/local es del grupo staff) no se ejecuta nunca."""

    def setUp(self):
        import shutil
        import tempfile
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.mark = os.path.join(self.d, "ran")
        for name in ("sudo", "systemctl", "nft", "id", "true"):
            fake = os.path.join(self.d, name)
            with open(fake, "w") as f:
                f.write(f"#!/bin/sh\necho {name} >> {self.mark}\necho falso\n")
            os.chmod(fake, 0o755)
        p = mock.patch.dict(os.environ, {"PATH": self.d + os.pathsep + os.environ.get("PATH", ""),
                                         "LD_PRELOAD": "/nada/x.so", "LANG": "es_ES.UTF-8"})
        p.start()
        self.addCleanup(p.stop)

    def test_a_fake_sudo_first_in_the_path_never_runs(self):
        import shutil
        self.assertEqual(shutil.which("sudo"), os.path.join(self.d, "sudo"))   # el PATH del proceso lo encontraría
        for argv in (["sudo", "-n", "-l", "-U", "nadie"], ["systemctl", "--version"], ["nft", "--version"],
                     ["id", "-u"], ["true"]):
            try:
                r = runcmd.run(argv, timeout=10, capture_output=True, text=True)
                self.assertNotIn("falso", r.stdout)
            except FileNotFoundError:
                pass                                   # no está en el sistema: falla como un programa que no está
            runcmd.output(argv, timeout=10)
        self.assertFalse(os.path.exists(self.mark), "se ejecutó un programa del PATH del proceso")

    def test_the_admins_and_the_guard_ask_the_real_sudo(self):
        from arx.modules import admins, guard
        guard._sudo_runs.clear()
        self.addCleanup(guard._sudo_runs.clear)
        admins._by_sudo("nadie-arx-prueba")
        guard._sudo_says_admin("nadie-arx-prueba")
        self.assertFalse(os.path.exists(self.mark), "admins o el guardián lanzaron el sudo del PATH del proceso")

    def test_nothing_of_the_process_environment_goes_along(self):
        seen = []
        with mock.patch.object(subprocess, "run", lambda argv, **kw: seen.append(kw) or Done()):
            runcmd.run(["sudo", "-n", "-l", "-U", "x"], timeout=5, capture_output=True)
        self.assertEqual(seen[0]["env"], {"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C"})
        self.assertTrue(seen[0]["executable"].startswith(("/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/")))

    def test_tool_looks_only_in_the_system_folders(self):
        self.assertIsNone(runcmd.tool("../sudo"))
        self.assertIsNone(runcmd.tool(os.path.join(self.d, "sudo")))
        got = runcmd.tool("sh")
        self.assertTrue(got and os.path.dirname(got) in runcmd.SYSTEM_PATH.split(":"), got)

    def test_a_deadline_kills_and_reaps(self):
        sleep = runcmd.tool("sleep")
        if not sleep:
            self.skipTest("sin sleep en el sistema")
        t = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            runcmd.run(["sleep", "30"], timeout=0.3)
        self.assertLess(time.monotonic() - t, 5)


class NoPathFromTheProcessPath(unittest.TestCase):
    """Revisión de sudopath (S1, S4): ningún resultado de shutil.which (el PATH del proceso) decide qué se ejecuta ni
    si algo está: runcmd.tool() (SYSTEM_PATH). shutil.which solo con un path= explícito, y la excepción que se nombra."""

    def test_no_shutil_which_without_an_explicit_path(self):
        """Ni llamado sin path=, ni pasado como función (un valor por defecto `which=shutil.which`: revisión
        rev-sudopath2, T1)."""
        found = []
        for rel, tree in _trees():
            explicit = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "which" \
                        and any(k.arg == "path" for k in node.keywords):
                    explicit.add(id(node.func))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr == "which" and isinstance(node.value, ast.Name) \
                        and node.value.id == "shutil" and id(node) not in explicit:
                    found.append(f"{rel}:{node.lineno}")
        self.assertEqual(found, [])

    def test_the_package_manager_gets_the_system_proxy_and_language_not_the_process_ones(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        envf, locf, sysd = (os.path.join(d, n) for n in ("environment", "locale", "system.conf"))
        with open(envf, "w") as f:
            f.write('http_proxy="http://proxy.lan:3128"\nHTTPS_PROXY=http://proxy.lan:3128\nPATH=/nada\nEDITOR=vi\n')
        with open(locf, "w") as f:
            f.write("LANG=es_ES.UTF-8\nLC_TIME=es_ES.UTF-8\n")
        with open(sysd, "w") as f:
            f.write('[Manager]\nDefaultEnvironment="no_proxy=localhost,127.0.0.1" OTRA=x\n')
        with mock.patch.object(runcmd, "ENVIRONMENT_FILE", envf), mock.patch.object(runcmd, "LOCALE_FILES", (locf,)), \
                mock.patch.object(runcmd, "SYSTEMD_CONF", (sysd,)), \
                mock.patch.object(runcmd, "_trusted", lambda path: True), \
                mock.patch.object(runcmd, "usr_local_writers", lambda: []), \
                mock.patch.dict(os.environ, {"http_proxy": "http://del-proceso:1", "LANG": "fr_FR.UTF-8"}):
            admin, query = runcmd.admin_env(NEEDRESTART_MODE="a"), runcmd.query_env()
        self.assertEqual(admin, {"PATH": runcmd.PKG_PATH, "LANG": "es_ES.UTF-8", "LC_TIME": "es_ES.UTF-8",
                                 "http_proxy": "http://proxy.lan:3128", "HTTPS_PROXY": "http://proxy.lan:3128",
                                 "no_proxy": "localhost,127.0.0.1", "DEBIAN_FRONTEND": "noninteractive",
                                 "NEEDRESTART_MODE": "a"})
        self.assertEqual(query, {"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C", "http_proxy": "http://proxy.lan:3128",
                                 "HTTPS_PROXY": "http://proxy.lan:3128", "no_proxy": "localhost,127.0.0.1"})
        # el programa, siempre el del sistema; sus scripts y ganchos, con el PATH de servicio de systemd
        seen = []
        with mock.patch.object(subprocess, "run", lambda argv, **kw: seen.append(kw) or Done()), \
                mock.patch.object(runcmd, "tool", lambda name: f"/usr/bin/{name}"):
            runcmd.run(["apt-get", "-y", "install", "x"], timeout=5, env=admin)
            runcmd.run(["apt-get", "-y", "install", "x"], timeout=5, env={"PATH": "/tmp/malo:/usr/bin"})
        self.assertEqual((seen[0]["executable"], seen[0]["env"]["PATH"]), ("/usr/bin/apt-get", runcmd.PKG_PATH))
        self.assertEqual(seen[1]["env"]["PATH"], runcmd.SYSTEM_PATH)            # otro PATH pedido: el fijo


class SystemEnvironmentOnlyFromRoot(unittest.TestCase):
    """Revisión rev-sudopath2: T2 (el proxy y el idioma, solo de ficheros de root que nadie más escribe), el PATH de
    servicio para el gestor de paquetes solo si /usr/local es de root (mejora del revisor) y T3 (arx con pip)."""

    def setUp(self):
        import shutil
        import tempfile
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.envf = os.path.join(self.d, "environment")
        with open(self.envf, "w") as f:
            f.write('http_proxy="http://proxy.lan:3128"\n')

    def test_a_file_not_only_roots_gives_nothing_and_doctor_names_it(self):
        st = os.stat(self.envf)
        root_like = lambda path: os.stat(path).st_uid == st.st_uid and not os.stat(path).st_mode & 0o022   # noqa: E731
        with mock.patch.object(runcmd, "ENVIRONMENT_FILE", self.envf), mock.patch.object(runcmd, "LOCALE_FILES", ()), \
                mock.patch.object(runcmd, "SYSTEMD_CONF", ()), mock.patch.object(runcmd, "_trusted", root_like):
            os.chmod(self.envf, 0o644)
            self.assertEqual(runcmd.system_proxy(), {"http_proxy": "http://proxy.lan:3128"})
            self.assertEqual(runcmd.untrusted_env_files(), [])
            os.chmod(self.envf, 0o664)                                      # el grupo puede escribirlo
            self.assertEqual(runcmd.system_proxy(), {})
            self.assertEqual(runcmd.untrusted_env_files(), [self.envf])
        with mock.patch.object(runcmd, "ENVIRONMENT_FILE", self.envf), mock.patch.object(runcmd, "LOCALE_FILES", ()), \
                mock.patch.object(runcmd, "SYSTEMD_CONF", ()):
            os.chmod(self.envf, 0o644)                                      # de otro dueño que root (quien corre esto)
            self.assertEqual(runcmd.system_proxy(), {} if os.geteuid() != 0 else {"http_proxy": "http://proxy.lan:3128"})

    def test_the_package_manager_keeps_usr_local_only_if_it_is_roots(self):
        with mock.patch.object(runcmd, "usr_local_writers", lambda: []):
            self.assertEqual(runcmd.admin_env()["PATH"], runcmd.PKG_PATH)
        with mock.patch.object(runcmd, "usr_local_writers", lambda: ["/usr/local/bin: g+w staff (ana)"]):
            self.assertEqual(runcmd.admin_env()["PATH"], runcmd.SYSTEM_PATH)

    def test_usr_local_writers_names_owner_group_with_members_and_others(self):
        import grp
        me = os.stat(self.d)
        try:
            gname = grp.getgrgid(me.st_gid).gr_name
        except KeyError:
            gname = str(me.st_gid)
        dirs = [os.path.join(self.d, n) for n in ("a", "b", "c")]
        for d in dirs:
            os.mkdir(d)
        os.chmod(dirs[1], 0o777)
        with mock.patch.object(runcmd, "USR_LOCAL", tuple(dirs)):
            got = runcmd.usr_local_writers()
        if os.geteuid() != 0:
            self.assertIn(f"{dirs[0]}: uid {me.st_uid}", got)
        self.assertIn(f"{dirs[1]}: o+w", got)
        self.assertTrue(gname)

    def test_arx_with_pip_runs_as_its_module_and_never_from_the_process_path(self):
        import sys as _sys
        from arx.modules import remote, service
        with mock.patch.object(runcmd, "tool", lambda name: None), mock.patch.object(_sys, "argv", ["/usr/local/bin/arx"]):
            self.assertEqual(service.arx_command(), [_sys.executable, "-m", "arx.cli"])
            self.assertEqual(remote._arx_path(), f"{_sys.executable} -m arx.cli")
        with mock.patch.object(runcmd, "tool", lambda name: f"/usr/bin/{name}"), \
                mock.patch.object(_sys, "argv", ["/usr/bin/arx"]):
            self.assertEqual(service.arx_command(), ["/usr/bin/arx"])
        with mock.patch.object(_sys, "argv", ["/usr/lib/arx/arx.pyz"]):
            self.assertEqual(service.arx_command(), [_sys.executable, "-I", "-S", "/usr/lib/arx/arx.pyz"])

    def test_the_guard_still_runs_the_daily_update_with_pip(self):
        import sys as _sys
        from arx.modules import guard, maintenance, sensors, vulns
        launched = []
        guard._vulns_running.clear()
        self.addCleanup(guard._vulns_running.clear)
        with mock.patch.object(runcmd, "tool", lambda name: None), mock.patch.object(_sys, "argv", ["/usr/local/bin/arx"]), \
                mock.patch.object(vulns, "settings", lambda cfg=None: {"enabled": True}), \
                mock.patch.object(vulns, "due", lambda: True), mock.patch.object(sensors, "_is_root", lambda: True), \
                mock.patch.object(maintenance, "_in_arx_service", lambda: False), \
                mock.patch.object(guard.runcmd, "run", lambda argv, **kw: launched.append(argv) or Done()), \
                mock.patch.object(guard.config, "load_config", lambda: {}):
            guard._vulns_tick()
            for _ in range(50):
                if launched:
                    break
                time.sleep(0.05)
        self.assertEqual(launched[0], [_sys.executable, "-m", "arx.cli", "vulns", "update"])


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


def _isolate(test):
    import shutil
    import tempfile
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    for k, sub in (("ARX_STATE_DIR", "state"), ("ARX_CONFIG_DIR", "cfg")):
        p = mock.patch.dict(os.environ, {k: os.path.join(d, sub)})
        p.start()
        test.addCleanup(p.stop)
    return d


class EveryLaunchHasADeadline(unittest.TestCase):
    """R5c y su revisión: lo que pasa si un lanzamiento no termina a tiempo, y si no se puede lanzar."""

    def setUp(self):
        self.calls = []
        self.fail_with = None

        def hung(argv, **kw):
            self.calls.append((list(argv), kw.get("timeout")))
            if self.fail_with is not None:
                raise self.fail_with
            raise subprocess.TimeoutExpired(argv, kw.get("timeout") or 0)
        self.hung = hung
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
        with mock.patch.object(runcmd, "tool", lambda name: f"/usr/bin/{name}"), \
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

    def test_profile_says_systemctl_could_not_run(self):
        import contextlib
        import io
        out = io.StringIO()
        self.fail_with = FileNotFoundError(2, "No such file or directory", "systemctl")
        with mock.patch.object(selfprofile.os, "geteuid", lambda: 0), contextlib.redirect_stdout(out):
            self.assertEqual(selfprofile.run_cli(5, wait=False), 1)
        self.assertIn("no se pudo ejecutar systemctl", out.getvalue())
        self.assertNotIn("no respondió", out.getvalue())

    def test_the_witness_user_creation_fails_cleanly(self):
        import contextlib
        import io

        from arx.modules import witness_server
        out = io.StringIO()
        with mock.patch.object(witness_server.sys, "platform", "linux"), \
                mock.patch.object(witness_server.os, "geteuid", lambda: 0), contextlib.redirect_stdout(out):
            self.assertEqual(witness_server.install("127.0.0.1:8443"), 1)
        self.assertEqual(self.calls, [(["id", "-u", witness_server.USER], 30)])
        self.assertIn("id no respondió en 30 s", out.getvalue())
        self.fail_with = PermissionError(13, "Permission denied")
        out = io.StringIO()
        with mock.patch.object(witness_server.sys, "platform", "linux"), \
                mock.patch.object(witness_server.os, "geteuid", lambda: 0), contextlib.redirect_stdout(out):
            self.assertEqual(witness_server.install("127.0.0.1:8443"), 1)
        self.assertIn("Permission denied", out.getvalue())
        self.assertNotIn("no respondió", out.getvalue())

    def _uninstall(self) -> str:
        import contextlib
        import io

        from arx import config
        from arx.modules import gate, profile, response, selfprotect, sensors, service
        d = _isolate(self)
        config.write_json(config.state_dir() / "dns_early.json", {"v": 1})
        out = io.StringIO()
        with mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "DROPIN_DIRS", ()), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(d, "planned")), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": False}), \
                mock.patch.object(selfprotect, "remove_dropin", lambda: True), \
                mock.patch.object(service, "systemctl", lambda *a, **k: None), \
                mock.patch.object(service, "_units", lambda: ()), \
                mock.patch.object(service, "_seal_extra", lambda *a, **k: None), \
                mock.patch.object(service, "DNSEARLY_UNIT_PATH", os.path.join(d, "u")), \
                mock.patch.object(service.maintenance, "stop_all", lambda: None), \
                mock.patch.object(runcmd, "tool", lambda c: "/usr/sbin/nft" if c == "nft" else None), \
                mock.patch.object(gate, "UNIT_PATH", os.path.join(d, "g")), \
                mock.patch.object(profile, "release_all", lambda: None), \
                mock.patch.object(response, "release_all_confinements", lambda: 0), \
                mock.patch.object(sensors, "remove_audit_rules_file", lambda: None), \
                contextlib.redirect_stdout(out):
            self.assertEqual(service.uninstall(), 0)
        self.assertIn((["nft", "delete", "table", "inet", "arx"], 30), self.calls)
        self.assertFalse((config.state_dir() / "dns_early.json").exists())   # y la desinstalación sigue
        return out.getvalue()

    def test_uninstall_goes_on_when_nftables_does_not_answer(self):
        from arx.i18n import tr
        out = self._uninstall()
        self.assertIn("nftables no respondió: quita a mano la tabla de Arx con  sudo nft delete table inet arx", out)
        self.assertIn(tr("✓ Arx service removed."), out)

    def test_uninstall_goes_on_when_nft_cannot_run(self):
        from arx.i18n import tr
        self.fail_with = PermissionError(13, "Permission denied")
        out = self._uninstall()
        self.assertIn("no se pudo ejecutar nft", out)
        self.assertIn("sudo nft delete table inet arx", out)
        self.assertIn(tr("✓ Arx service removed."), out)

    def test_remote_init_when_useradd_does_not_answer(self):
        import pwd

        from arx.modules import remote
        _isolate(self)
        with mock.patch.object(pwd, "getpwnam", side_effect=KeyError(remote.ACCOUNT)):
            ok, lines = remote.init({}, run=self.hung)
        self.assertFalse(ok)
        self.assertEqual(self.calls[0][1], 60)
        self.assertEqual(self.calls[0][0][0], "useradd")
        self.assertEqual(len(self.calls), 1)                      # no sigue con usermod ni con sudoers
        self.assertIn("useradd no respondió en 60 s", lines[-1])

    def test_remote_off_when_userdel_does_not_answer(self):
        import pwd

        from arx.modules import proposals, remote
        d = _isolate(self)
        with mock.patch.object(pwd, "getpwnam", lambda name: object()), \
                mock.patch.object(remote, "AUTH_KEYS", os.path.join(d, "keys")), \
                mock.patch.object(remote, "SUDOERS", os.path.join(d, "sudoers")), \
                mock.patch.object(remote, "SSHD_DROPIN", os.path.join(d, "sshd.conf")), \
                mock.patch.object(proposals, "_reload_sshd", lambda: True):
            ok, lines = remote.off(run=self.hung)
        self.assertFalse(ok)
        self.assertEqual(self.calls, [(["userdel", remote.ACCOUNT], 60)])
        self.assertIn("userdel no respondió en 60 s", "\n".join(lines))
        self.assertIn("sudo userdel " + remote.ACCOUNT, "\n".join(lines))


class EveryLaunchGoesThroughRuncmd(unittest.TestCase):
    def test_direct_launches_only_where_listed(self):
        """Las llamadas y también las referencias (`run=subprocess.run` por defecto, `run or subprocess.run`,
        `subprocess.Popen.__init__`): lo que se pasa como valor se acaba llamando igual."""
        bad, calls, refs = [], 0, 0
        for name, tree in _trees():
            called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)):
                    continue
                key = (node.value.id, node.attr)
                if key not in LAUNCHERS:
                    continue
                if id(node) in called:
                    calls += 1
                else:
                    refs += 1
                if f"{key[0]}.{key[1]}" not in DIRECT.get(name, set()):
                    bad.append(f"{name}:{node.lineno} {key[0]}.{key[1]}")
        self.assertGreater(calls, 5)
        self.assertGreater(refs, 2)        # la barrera del gate y arx profile
        self.assertEqual(bad, [])

    def test_every_runcmd_call_has_a_deadline(self):
        missing, calls = [], 0
        for name, tree in _trees():
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "runcmd"
                        and node.func.attr in ("run", "output")):
                    continue
                calls += 1
                kws = {k.arg: k.value for k in node.keywords}
                if "timeout" not in kws or (isinstance(kws["timeout"], ast.Constant) and kws["timeout"].value is None):
                    missing.append(f"{name}:{node.lineno}")
        self.assertGreater(calls, 150)
        self.assertEqual(missing, [])

    def test_an_injected_run_also_has_a_deadline(self):
        """Las funciones que reciben `run` (para las pruebas) y lanzan con runcmd.run si no se les da: cada llamada a
        `run(...)` lleva su plazo."""
        missing, funcs = [], 0
        for name, tree in _trees():
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
                if not any(a.arg == "run" for a in args):
                    continue
                defaults = [ast.unparse(d) for d in fn.args.defaults + fn.args.kw_defaults if d is not None]
                fallback = [ast.unparse(n.value) for n in ast.walk(fn) if isinstance(n, ast.Assign)
                            and [ast.unparse(x) for x in n.targets] == ["run"]]
                if "runcmd.run" not in defaults and "run or runcmd.run" not in fallback:
                    continue
                funcs += 1
                for c in ast.walk(fn):
                    if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "run" and \
                            "timeout" not in {k.arg for k in c.keywords}:
                        missing.append(f"{name}:{c.lineno} {fn.name}")
        self.assertGreaterEqual(funcs, 12)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()

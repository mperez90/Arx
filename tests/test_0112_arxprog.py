"""0.1.2 (arxid) · Qué proceso corre el programa de Arx, y solo ese: su orden entera, su intérprete por el fichero que ejecuta
(comprobado con su paquete si no es el mismo), lo que carga y lo que ve.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import arxprog, fusefence, pkgdb, pkgseal, procid, provenance, service  # noqa: E402

PYZ = "/usr/lib/arx/arx.pyz"
PY = ["python3", "-I", "-S"]


class TheOrder(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(arxprog, "programs", lambda: frozenset({(PYZ,)}))
        p.start()
        self.addCleanup(p.stop)

    def test_whole(self):
        for unit, args in (("arx.service", ["guard"]), ("arx.service", ["guard", "--enforce"]),
                           ("arx-gate.service", ["gate", "run"]), ("arx-dnsearly.service", ["service", "dns-watch"])):
            self.assertTrue(arxprog.runs_unit([*PY, PYZ, *args], unit), args)
            self.assertTrue(arxprog.runs_unit(["/usr/bin/python3.12", PYZ, *args], unit), args)

    def test_nothing_more_and_nothing_else(self):
        for argv in ([*PY, PYZ, "guard", "--x"], [*PY, PYZ, "guard", "guard"], [*PY, PYZ, "gate", "run"], [*PY, PYZ],
                     [*PY, "-c", "x", PYZ, "guard"], [*PY, "-X", "dev", PYZ, "guard"], [*PY, "-W", PYZ, "guard"],
                     [*PY, "/tmp/arx.pyz", "guard"], [*PY, "/usr/lib/arx/../arx/arx.pyz", "guard"], ["bash", PYZ, "guard"],
                     [PYZ, "guard"], [*PY, "-", PYZ, "guard"], [*PY, "", PYZ, "guard"], [*PY, PYZ, "", "guard"],
                     [*PY, "-m", "arx.cli", "guard"], [*PY, "-m", "x", PYZ, "guard"], [], None):
            self.assertFalse(arxprog.runs_unit(argv, "arx.service"), argv)
        self.assertFalse(arxprog.runs_unit([*PY, PYZ, "guard"], "arx-other.service"))

    def test_the_relay(self):
        s = ["--set", "/sys/fs/bpf/arx-set-1"]
        for rest, want in ((s, True), ([*s, *s, "--pyz-digest", "sha256:ab", "--probe-pids", "1:2"], True), ([], False),
                           (["--pyz-digest", "x"], False), ([*s, "--other", "x"], False), ([*s, "--set"], False)):
            self.assertEqual(arxprog.is_relay([*PY, PYZ, "gate", "relay", *rest]), want, rest)
        self.assertFalse(arxprog.is_relay([*PY, PYZ, "gate", "run", *s]))
        self.assertFalse(arxprog.is_relay([*PY, "/tmp/x.pyz", "gate", "relay", *s]))

    def test_as_a_unit_writes_it(self):
        for words, want in ((["/usr/bin/env", *PY, PYZ, "guard"], ((PYZ,), ["guard"])),
                            (["/usr/local/bin/arx", "guard"], (("/usr/local/bin/arx",), ["guard"])),
                            (["/usr/bin/python3", "-m", "arx.cli", "gate", "run"], (("-m", "arx.cli"), ["gate", "run"])),
                            (["arx", "guard"], None), (["/bin/sh", "-c", "x"], None), ([], None)):
            self.assertEqual(arxprog.command_of(words), want, words)


class ItsPrograms(unittest.TestCase):
    """Qué programa es Arx: para un servicio, el suyo; para la consola, el suyo y el de la unidad instalada."""

    def programs(self, orig, unit=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "arx.service")
        if unit is not None:
            with open(path, "w") as f:
                f.write(f"[Service]\nExecStart={unit}\n")
        with mock.patch.object(sys, "orig_argv", orig, create=True), mock.patch.object(service, "UNIT_PATH", path), \
                mock.patch.object(sys, "executable", "/usr/bin/python3"):
            return arxprog.programs()

    def test_a_service_only_its_own(self):
        for args in (["guard"], ["gate", "run"], ["gate", "relay", "--set", "x"]):
            self.assertEqual(self.programs(["python3", "-I", PYZ, *args], unit="/usr/local/bin/arx guard"), {(PYZ,)}, args)

    def test_the_console_and_the_installed_unit(self):
        self.assertEqual(self.programs(["python3", "/home/u/.local/bin/arx", "status"], unit=f"/usr/bin/env python3 {PYZ} guard"),
                         {("/home/u/.local/bin/arx",), (PYZ,)})
        self.assertEqual(self.programs(["python3", "-m", "unittest"], unit="/usr/bin/python3 -m arx.cli guard --enforce"),
                         {("-m", "arx.cli")})

    def test_without_any_the_packaged_one(self):
        self.assertEqual(self.programs(["python3", "x.py"]), {(PYZ,)})
        self.assertEqual(self.programs(["python3", "x.py"], unit="/bin/sh /tmp/x guard"), {(PYZ,)})


class Interpreter(unittest.TestCase):
    SYS = "/usr/bin/python3.12"

    def setUp(self):
        self.exe = {os.getpid(): (1, 10), 500: (1, 10), 501: (1, 11)}      # pid → (dispositivo, inodo) de lo que ejecuta
        self.link = {500: self.SYS, 501: self.SYS}
        self.file = {self.SYS: (1, 11)}
        self.state, self.asked, self.sealed, self.origin = "intact", [], True, "archive"
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.sums = os.path.join(d, "p.md5sums")
        open(self.sums, "w").close()

        def st(ident):
            return mock.Mock(st_dev=ident[0], st_ino=ident[1], st_size=5, st_mtime_ns=6, st_ctime_ns=7) if ident else None

        def package(path):
            self.asked.append(path)
            return self.state
        for obj, name, new in ((fusefence, "stat_proc_exe", lambda pid: st(self.exe.get(pid))),
                               (procid, "running_exe", lambda pid: self.link.get(pid)),
                               (procid, "system_file", lambda p: st(self.file.get(p))),
                               (procid, "_status", lambda pid: {"uid": [0] * 4, "tracerpid": 0} if pid in self.exe else None),
                               (procid, "_replaced_ok", lambda link, path, since: self.replaced),
                               (procid, "started_at", lambda pid: 1.0), (procid, "package_state", package),
                               (pkgdb, "backend", lambda: self.kind), (provenance, "package_of", lambda p: "python3.12-minimal"),
                               (provenance, "_md5sums_files", lambda pkg: [self.sums, "/nonexistent"]),
                               (pkgseal, "origin", lambda pkg: self.origin),
                               (pkgseal, "manifest_ok", lambda pkg, path=None: self.sealed)):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.kind, self.replaced = "dpkg", False
        self.forget()
        self.addCleanup(self.forget)

    @staticmethod
    def forget():
        arxprog._own_exe.clear()
        arxprog._verdicts.clear()
        arxprog._todo.clear()

    def test_the_same_file_needs_nothing_else(self):
        self.link[500] = "/usr/bin/python3.12 (deleted)"
        self.assertIsNone(arxprog.interpreter_why(500))
        self.assertEqual(self.asked, [])

    def test_the_same_number_on_another_disk_is_another_file(self):
        self.exe[500] = (2, 10)
        self.file.clear()
        self.assertIn("is not the system's", arxprog.interpreter_why(500))

    def test_another_one_as_its_package_installed_it(self):
        self.assertIsNone(arxprog.interpreter_why(501))
        self.assertIsNone(arxprog.interpreter_why(501))
        self.assertEqual(self.asked, [self.SYS])                            # se comprueba una vez

    def test_it_is_checked_again_after_a_while_or_if_it_changes(self):
        now = [1000.0]
        with mock.patch.object(arxprog.time, "monotonic", lambda: now[0]):
            arxprog.interpreter_why(501)
            now[0] += arxprog.VERDICT_S - 1
            arxprog.interpreter_why(501)
            self.assertEqual(len(self.asked), 1)
            now[0] += 2
            self.state = "modified"
            self.assertIn("is not as its package installed it", arxprog.interpreter_why(501))
            self.file[self.SYS] = self.exe[501] = (1, 12)
            self.state = "intact"
            self.assertIsNone(arxprog.interpreter_why(501))

    def test_what_is_not_the_system_python(self):
        for link, ident, want in (("/usr/bin/bash", (1, 11), "interpreter: /usr/bin/bash"),
                                  ("/opt/python3.12", (1, 11), "is not the system's"),
                                  (self.SYS, (1, 99), "is not the system's"),              # otro fichero con su nombre
                                  (None, (1, 11), "cannot be read")):
            self.link[501], self.exe[501] = link, ident
            self.assertIn(want, arxprog.interpreter_why(501), link)
        self.assertEqual(arxprog.interpreter_why(999), arxprog.GONE)

    def test_replaced_while_running(self):
        self.link[501] = self.SYS + " (deleted)"
        self.assertIn("was removed", arxprog.interpreter_why(501))
        self.replaced = True
        self.assertEqual(arxprog.interpreter_why(501), arxprog.REPLACED)

    def test_removed_while_running(self):
        """Ya no está en su ruta: lo dice el gestor, que apuntó cuándo se quitó su paquete."""
        from arx.modules import exeid
        self.link[501] = self.SYS + " (deleted)"
        del self.file[self.SYS]
        with mock.patch.object(procid, "_removed_ok", lambda link, path: True):
            self.assertEqual(arxprog.interpreter_why(501), arxprog.REMOVED)
        for got, want in ((exeid.REMOVED, None), (None, arxprog.PENDING),
                          (exeid.OTHER, f"interpreter: {self.SYS} was removed, and not by its package")):
            with mock.patch.object(exeid, "replaced", lambda *a, got=got, **k: got):
                self.assertEqual(arxprog.replaced_why(501), want, got)

    def test_who_replaced_it(self):
        from arx.modules import exeid
        self.link[501], self.asks = self.SYS + " (deleted)", []

        def by(link, path, started, ask=True):
            self.asks.append((link, path, ask))
            return self.by
        with mock.patch.object(exeid, "replaced", by):
            for self.by, want in ((exeid.UPDATED, None), (exeid.COPY, None), (None, arxprog.PENDING),
                                  (exeid.OTHER, f"interpreter: {self.SYS} was replaced, and not by its package"),
                                  (exeid.FOREIGN, f"interpreter: {self.SYS} was replaced, and not by its package")):
                self.assertEqual(arxprog.replaced_why(501), want, self.by)
            self.by = exeid.UPDATED
            self.forget()
            self.state = "modified"                                              # el de ahora no es el del paquete
            self.assertIn("is not as its package installed it", arxprog.replaced_why(501))
            self.assertEqual(self.asks[-1], (f"{arxprog.PROC}/501/exe", self.SYS, True))
            arxprog.replaced_why(501, defer=True)
            self.assertIs(self.asks[-1][2], False)
            del self.file[self.SYS]
            self.assertIn("was removed", arxprog.replaced_why(501))
            self.assertEqual(arxprog.replaced_why(999), arxprog.GONE)
            self.kind, n = "none", len(self.asks)                               # no hay a quién preguntar
            self.assertIsNone(arxprog.replaced_why(501))
            self.assertEqual(len(self.asks), n)

    def test_what_its_package_says(self):
        for state, origin, want in (("modified", "archive", "is not as its package installed it"),
                                    ("foreign", "archive", "is not from a package"), (None, "archive", arxprog.PENDING),
                                    ("intact", "local", "nobody signed the package"), ("intact", "mismatch", "nobody signed")):
            self.forget()
            self.state, self.origin = state, origin
            self.assertIn(want, arxprog.interpreter_why(501))
        self.assertEqual(arxprog.interpreter_why(501), arxprog.interpreter_why(501))

    def test_no_answer_is_not_kept(self):
        self.state = None
        self.assertEqual(arxprog.interpreter_why(501), arxprog.PENDING)
        self.state = "intact"
        self.assertIsNone(arxprog.interpreter_why(501))
        self.forget()
        with mock.patch.object(pkgseal, "origin", side_effect=OSError):
            self.assertEqual(arxprog.interpreter_why(501), arxprog.PENDING)

    def test_strict_needs_the_verified_manifest(self):
        for sealed in (None, False):
            self.sealed = sealed
            self.assertEqual(arxprog.interpreter_why(501, strict=True), arxprog.PENDING)
        self.assertIsNone(arxprog.interpreter_why(501))
        self.sealed = True
        self.assertIsNone(arxprog.interpreter_why(501, strict=True))
        self.kind = "none"
        self.forget()
        self.assertIsNone(arxprog.interpreter_why(501))
        self.assertIn("no package database", arxprog.interpreter_why(501, strict=True))
        self.kind, self.sealed, self.origin = "rpm", None, "local"           # rpm: «intact» ya es con la firma
        self.forget()
        self.assertIsNone(arxprog.interpreter_why(501, strict=True))

    def test_in_the_gate_its_thread_checks_it(self):
        self.assertEqual(arxprog.interpreter_why(501, defer=True), arxprog.PENDING)
        self.assertEqual(self.asked, [])
        self.assertTrue(arxprog.verify_pending())
        self.assertEqual(self.asked, [self.SYS])
        self.assertIsNone(arxprog.interpreter_why(501, defer=True))
        self.assertFalse(arxprog.verify_pending())
        with mock.patch.object(arxprog.time, "monotonic", lambda: 1e9):
            self.assertIsNone(arxprog.interpreter_why(501, defer=True))      # la de antes, mientras la repasa
            self.state = "modified"
            self.assertTrue(arxprog.verify_pending())
            self.assertIn("is not as", arxprog.interpreter_why(501, defer=True))
        self.state = None
        self.forget()
        arxprog.interpreter_why(501, defer=True)
        self.assertFalse(arxprog.verify_pending())

    def test_everything_together(self):
        with mock.patch.object(arxprog, "loaded_why", lambda pid: "code: /x"), mock.patch.object(arxprog, "view_why", lambda pid: "v"):
            self.assertEqual(arxprog.why_not(500), "code: /x")
            self.assertIsNone(arxprog.why_not(os.getpid()))
            self.link[501] = "/bin/bash"
            self.assertEqual(arxprog.why_not(501), "interpreter: /bin/bash")
            self.assertEqual(arxprog.why_not(999), arxprog.GONE)
            for st, want in (({"uid": [0, 0, 0, 5], "tracerpid": 0}, "account"), ({"uid": [0], "tracerpid": 0}, "account"),
                             ({"uid": [0] * 4, "tracerpid": 77}, "traced by 77")):
                with mock.patch.object(procid, "_status", lambda pid, st=st: st):
                    self.assertTrue(arxprog.why_not(500).startswith(want))


class _Proc(unittest.TestCase):
    """/proc de mentira para lo que se lee de cada proceso."""

    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        p = mock.patch.object(arxprog, "PROC", self.proc)
        p.start()
        self.addCleanup(p.stop)

    def put(self, pid, name, text):
        os.makedirs(os.path.join(self.proc, str(pid)), exist_ok=True)
        with open(os.path.join(self.proc, str(pid), name), "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())


class WhatItLoads(_Proc):
    LIBC = "7f0-7f1 r-xp 00000000 fd:01 200 /usr/lib/x86_64-linux-gnu/libc.so.6\n"

    def setUp(self):
        super().setUp()
        self.preload = os.path.join(self.proc, "preload")
        self.put(os.getpid(), "maps", self.LIBC + "7f0-7f1 r-xp 0 fd:01 300 /opt/agent/lib.so\n")

    def why(self, maps="", env=b"LANG=C\0HOME=/root\0", preload=None):
        self.put(500, "maps", self.LIBC + maps)
        self.put(500, "environ", env)
        if preload is not None:
            with open(self.preload, "w") as f:
                f.write(preload)
        return arxprog.loaded_why(500, self.preload)

    def test_nothing_of_its_own(self):
        self.assertIsNone(self.why())
        self.assertIsNone(self.why("7f2-7f3 r-xp 0 fd:01 201 /usr/lib/python3.12/lib-dynload/_ssl.so\n"
                                   "7f4-7f5 rw-p 0 fd:01 9 /var/tmp/datos.db\n7f6-7f7 r-xp 0 00:00 0 [vdso]\n7f8-7f9 rwxp 0 00:00 0\n"))
        self.assertIsNone(self.why("7f2-7f3 r-xs 0 00:01 44 /memfd:libffi (deleted)\n"))
        self.assertEqual(arxprog.loaded_why(999, self.preload), arxprog.GONE)

    def test_what_both_have_is_of_the_system(self):
        self.assertIsNone(self.why("7f2-7f3 r-xp 0 fd:01 300 /opt/agent/lib.so\n"))      # un agente que va en todos

    def test_code_from_elsewhere(self):
        for line in ("7f2-7f3 r-xp 0 fd:01 301 /opt/agent/lib.so\n", "7f2-7f3 r-xp 0 fd:01 9 /tmp/x.so (deleted)\n",
                     "7f2-7f3 r-xp 0 00:01 45 /memfd:x (deleted)\n", "7f2-7f3 r-xp 0 fd:01 9 /dev/shm/a b.so\n"):
            self.assertTrue((self.why(line) or "").startswith("code: /"), line)

    def test_the_preload_of_the_system(self):
        lib = "7f2-7f3 r-xp 0 fd:01 9 /usr/lib/x86_64-linux-gnu/libx.so\n"
        self.assertIsNone(self.why(lib, preload=""))
        self.assertIn("code: ", self.why(lib, preload="# nota\n/usr/lib/$LIB/libx.so:/otra.so\n"))
        with mock.patch("builtins.open", side_effect=self._no_preload(open)):
            self.assertIn("ld.so.preload cannot be read", self.why(lib))

    def _no_preload(self, real):
        def opened(path, *a, **kw):
            if path == self.preload:
                raise PermissionError(13, "x")
            return real(path, *a, **kw)
        return opened

    def test_the_environment(self):
        for name in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONHOME", "GLIBC_TUNABLES"):
            self.assertEqual(self.why(env=b"A=1\0" + name.encode() + b"=x\0"), f"environment: {name}")
        self.assertIsNone(self.why(env=b"A=LD_PRELOAD=x\0XLD_PRELOAD=1\0https_proxy=http://10.0.0.1:3128\0"))


class WhatItSees(_Proc):
    ROOT = "20 1 fd:01 / / rw - ext4 /dev/vda1 rw\n30 20 00:05 / /proc rw - proc proc rw\n"

    def setUp(self):
        super().setUp()
        p = mock.patch.object(arxprog, "code_paths", lambda: (["/usr/bin/python3.12", PYZ], ["/usr/lib/python3.12"]))
        p.start()
        self.addCleanup(p.stop)
        self.put(os.getpid(), "mountinfo", self.ROOT)

    def why(self, text):
        self.put(500, "mountinfo", text)
        return arxprog.view_why(500)

    def test_the_same_files(self):
        self.assertIsNone(self.why(self.ROOT))
        self.assertIsNone(self.why("50 20 fd:01 / / ro - ext4 /dev/vda1 rw\n51 50 fd:01 /usr /usr ro - ext4 /dev/vda1 rw\n"
                                   "52 50 00:30 / /tmp rw - tmpfs tmpfs rw\n"))                  # ProtectSystem y PrivateTmp
        self.assertEqual(arxprog.view_why(999), arxprog.GONE)

    def test_others(self):
        for line, want in ((f"60 20 fd:01 /opt/x {PYZ} rw - ext4 /dev/vda1 rw\n", f"another {PYZ}"),
                           ("60 20 fd:01 /opt/x /usr/lib/arx rw - ext4 /dev/vda1 rw\n", f"another {PYZ}"),
                           ("60 20 00:40 / /usr/bin rw - tmpfs t rw\n", "another /usr/bin/python3.12"),
                           ("60 20 fd:01 /opt/x /usr/lib/python3.12/json rw - ext4 /dev/vda1 rw\n", "mounted inside /usr/lib/python3.12"),
                           ("60 20 00:40 / /usr rw - overlay o rw\n", "it sees another")):
            self.assertIn(want, self.why(self.ROOT + line) or "", line)
        self.assertIn("it sees another", self.why("50 1 fd:01 /srv/root / rw - ext4 /dev/vda1 rw\n"))      # otra raíz

    def test_a_mount_covered_by_another_does_not_count(self):
        self.assertIsNone(self.why(self.ROOT + "60 20 00:40 / /srv rw - tmpfs t rw\n61 60 00:41 / /srv/usr rw - tmpfs t rw\n"))

    def test_names_with_spaces(self):
        self.assertEqual(arxprog._unescape(r"/srv/a\040b\134c"), "/srv/a b\\c")


class WhatRunsInIt(_Proc):
    def test_it_changes_with_an_exec(self):
        line = "500 (python3 (x)) S " + " ".join(str(i) for i in range(1, 50))
        self.put(500, "stat", line)
        first = arxprog.image(500)
        self.assertEqual(len(first), 10)
        self.put(500, "stat", line.replace(" 24 ", " 2400 "))
        self.assertNotEqual(arxprog.image(500), first)
        self.put(500, "stat", line.replace(" 11 ", " 1100 "))          # su tiempo de cpu no dice nada
        self.assertEqual(arxprog.image(500), first)
        self.assertIsNone(arxprog.image(999))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux")
class ARealProcess(unittest.TestCase):
    @contextlib.contextmanager
    def child(self, env=None):
        p = subprocess.Popen([sys.executable, "-I", "-c", "print(1, flush=True); input()"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env={"LANG": "C", **(env or {})})
        try:
            p.stdout.readline()
            yield p
        finally:
            p.communicate(b"\n")

    def test_the_same_python_and_what_it_carries(self):
        arxprog._own_exe.clear()
        with self.child() as p:
            self.assertIsNone(arxprog.interpreter_why(p.pid))
            self.assertIsNone(arxprog.loaded_why(p.pid))
            self.assertIsNone(arxprog.view_why(p.pid))
            self.assertEqual(arxprog.image(p.pid), arxprog.image(p.pid))
            self.assertNotEqual(arxprog.image(p.pid), arxprog.image(os.getpid()))
            why = arxprog.why_not(p.pid)
            self.assertTrue(why is None if os.geteuid() == 0 else why.startswith("account"), why)
        with self.child({"PYTHONPATH": "/x"}) as p:
            self.assertEqual(arxprog.loaded_why(p.pid), "environment: PYTHONPATH")

    def test_another_program(self):
        p = subprocess.Popen(["sleep", "30"])
        try:
            self.assertTrue(arxprog.interpreter_why(p.pid).startswith("interpreter: "))
        finally:
            p.kill()
            p.wait()


if __name__ == "__main__":
    unittest.main()

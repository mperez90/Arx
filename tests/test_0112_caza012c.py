"""0.1.2 · rev-caza-012c: el programa yara juzga los bytes que leyó Arx, por descriptor, en una sola pasada y sin
privilegios (Y1); en la consola, un código que no vale espera lo mismo que una clave que no vale, por el mismo turno
(P1).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import io  # noqa: E402
import struct  # noqa: E402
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
from arx.modules import gate, sandbox, yara  # noqa: E402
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
        self.plans: list[tuple] = []

    def plan(self, exe, rules, data):
        self.plans.append((exe, list(rules), data))
        return {"entries": [], "size": 1, "rules": [f"/r{i}.yar" for i in range(len(rules))], "target": "/target"}

    def run_with(self, result, euid=0, uid=1900000000, arch="x86_64", mnt="/run/arx/yara-root"):
        seen = {}

        def launch(argv, pass_fds, preexec):
            seen.update(argv=argv, pass_fds=pass_fds, preexec=preexec)
            if isinstance(result, BaseException):
                raise result
            return result
        with mock.patch.object(yara.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara, "files", lambda: list(self.rules)), \
                mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: euid), \
                mock.patch.object(yara.os, "uname", lambda: SimpleNamespace(machine=arch)), \
                mock.patch.object(yara, "free_uid", lambda: uid), \
                mock.patch.object(yara, "_mountpoint", lambda: mnt), \
                mock.patch.object(yara, "root_plan", self.plan), \
                mock.patch.object(yara, "_launch", launch):
            return yara._system_yara(b"lo que leyo Arx"), seen

    def test_y1_yara_judges_the_bytes_arx_read_in_its_own_root_in_one_run_without_privileges(self):
        with mock.patch.object(yara, "_LIBC", []):
            hits, seen = self.run_with((0, "n1:r /target\nn7:fuera /target\nbasura\n"))
            self.assertTrue(yara._LIBC)                                         # la libc, cargada en el padre
        argv = seen["argv"]
        exe, rules, data = self.plans[-1]
        self.assertEqual((exe, data), ("/usr/bin/yara", b"lo que leyo Arx"))   # los bytes que leyó Arx…
        self.assertEqual(rules, [b"rule r { condition: true }\n"] * 2)
        self.assertEqual(argv[-1], "/target")                                  # …en la raíz del hijo, no la ruta
        self.assertEqual(argv[3:5], ["n0:/r0.yar", "n1:/r1.yar"])
        self.assertIn("--print-namespace", argv)
        self.assertEqual(seen["pass_fds"], ())                                 # nada heredado
        self.assertTrue(callable(seen["preexec"]))                             # el hijo sin privilegios
        # b08: n1 es el segundo fichero; un espacio que no es de ninguno no cuenta (una regla que no está en él:
        # RemainingYara)
        self.assertEqual(hits, [{"rule": "yara:r", "sev": "malicious", "why": "regla YARA r (b.yar)"}])
        self.assertEqual(yara.last()["engine"], "system")

    def test_y1_without_root_or_when_it_cannot_drop_privileges_the_own_engine_judges_and_says_so(self):
        hits, seen = self.run_with((0, ""), euid=1000)
        self.assertIsNone(hits)
        self.assertEqual(seen, {})                                              # ni se lanza
        self.assertIn("no se pudo ejecutar sin privilegios", yara.last_text())
        for kw in ({"uid": None}, {"arch": "mips64"}, {"mnt": None}):          # sin uid libre; otra arquitectura; sin raíz
            self.assertEqual(self.run_with((0, ""), **kw), (None, {}))
            self.assertEqual(yara.last()["why"], "unprivileged")
        hits, _seen = self.run_with((97, ""))
        self.assertIsNone(hits)
        self.assertIn("motor propio", yara.last_text())
        self.assertIn("no se pudo ejecutar sin privilegios", yara.last_text())   # el hijo no pudo bajar
        for result, why, text in (((None, ""), "timeout", "plazo"), ((-9, ""), "killed", "señal"),
                                  ((2, ""), "failed", "falló"), (subprocess.SubprocessError("x"), "failed", "falló")):
            hits, _seen = self.run_with(result)
            self.assertIsNone(hits)
            self.assertEqual(yara.last()["why"], why)                          # B5: muerto o colgado, se distingue
            self.assertIn(text, yara.last_text())

    def test_y1_arx_scan_says_who_judged_the_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            sandbox.render({"path": "/x", "ok": True, "verdict": "clean", "hits": [], "reasons": [], "size": 1,
                            "type": "data", "entropy": 0.0, "sha256": "0" * 64, "strings": [], "truncated": False, "shebang": None,
                            "yara": "el motor propio de Arx (el programa yara falló)"})
        self.assertIn("YARA       el motor propio de Arx (el programa yara falló)", buf.getvalue())

    def child(self, uid=1900000000, parent=4242, resuid=None, resgid=None, ppid=4242, prctl_rc=0, unshare_rc=0,
              loaded=True, mount_rc=0, root_error=None, plan=True, fprog=0xABC):
        """El hijo con todo lo del sistema simulado: lo que hace, en orden, y si sale con 97."""
        calls = []
        libc = mock.Mock()
        libc.unshare.side_effect = lambda flags: calls.append(("unshare", flags)) or unshare_rc
        libc.mount.side_effect = lambda *a: calls.append(("mount", a)) or mount_rc

        def build(p, lc, mnt):
            calls.append(("root", mnt))
            if root_error:
                raise root_error
        libc.prctl.side_effect = lambda *a: calls.append(("prctl", a)) or (prctl_rc(a) if callable(prctl_rc)
                                                                             else prctl_rc)
        exited = []

        def _exit(code):
            exited.append(code)
            raise SystemExit(code)
        with mock.patch.object(yara, "_LIBC", [libc] if loaded else []), \
                mock.patch("ctypes.CDLL", side_effect=AssertionError), \
                mock.patch.object(yara.resource, "setrlimit", lambda lim, v: calls.append(("rlimit", lim, v))), \
                mock.patch.object(yara.os, "setgroups", lambda g: calls.append(("setgroups", tuple(g)))), \
                mock.patch.object(yara.os, "setresgid", lambda *a: calls.append(("setresgid", a)), create=True), \
                mock.patch.object(yara.os, "setresuid", lambda *a: calls.append(("setresuid", a)), create=True), \
                mock.patch.object(yara.os, "getresuid", lambda: resuid or (uid, uid, uid), create=True), \
                mock.patch.object(yara.os, "getresgid", lambda: resgid or (uid, uid, uid), create=True), \
                mock.patch.object(yara.os, "getppid", lambda: ppid), \
                mock.patch.object(yara, "_build_root", build), \
                mock.patch.object(yara.os, "write", lambda fd, b: calls.append(("said", fd, b.decode())) or len(b)), \
                mock.patch.object(yara.os, "_exit", _exit):
            try:
                yara._child(uid, parent, fprog, {"entries": []} if plan else None, "/run/arx/yara-root")()
            except SystemExit:
                pass
        return calls, exited

    def test_y1_the_unprivileged_child_runs_nothing_if_it_cannot_leave_root(self):
        for kw in ({"unshare_rc": -1}, {"loaded": False},                       # sin espacios propios; sin libc
                   {"mount_rc": -1}, {"root_error": OSError("x")}, {"plan": False},   # B7: sin su raíz
                   {"resuid": (1900000000, 1900000000, 0)},                     # b03: el guardado aún de root
                   {"resgid": (1900000000, 0, 1900000000)},
                   {"ppid": 1},                                                 # Arx ya murió
                   {"prctl_rc": lambda a: -1 if a[0] == yara.PR_SET_SECCOMP else 0}):   # sin filtro de llamadas
            _calls, exited = self.child(**kw)
            self.assertEqual(exited, [97], kw)

    def test_y1_the_child_limits_everything_with_its_own_uid_and_dies_with_arx(self):
        import resource
        uid = 1900000000
        calls, exited = self.child(uid=uid)
        self.assertEqual(exited, [])
        self.assertEqual(calls[0], ("unshare", yara.CLONE_NEWNET | yara.CLONE_NEWIPC | yara.CLONE_NEWNS))   # B4, B7
        self.assertEqual(calls[1], ("mount", (None, b"/", None, yara.MS_REC | yara.MS_PRIVATE, None)))  # nada sale
        self.assertEqual(calls[2], ("root", "/run/arx/yara-root"))           # su raíz, antes de bajar de uid
        limits = {c[1]: c[2] for c in calls if c[0] == "rlimit"}
        self.assertEqual(limits, {resource.RLIMIT_CPU: (yara.YARA_CPU_S, yara.YARA_CPU_S),          # b05
                                  resource.RLIMIT_AS: (yara.YARA_MEM_MB << 20, yara.YARA_MEM_MB << 20),
                                  resource.RLIMIT_FSIZE: (0, 0), resource.RLIMIT_CORE: (0, 0),     # b04
                                  resource.RLIMIT_NPROC: (yara.YARA_NPROC, yara.YARA_NPROC)})      # B2: uid propio
        names = [c[0] if c[0] != "prctl" else c[1][0] for c in calls]
        self.assertEqual(names[-6:], [yara.PR_SET_NO_NEW_PRIVS, "setgroups", "setresgid", "setresuid",
                                      yara.PR_SET_PDEATHSIG, yara.PR_SET_SECCOMP])   # la muerte, tras el uid
        self.assertIn(("setresuid", (uid, uid, uid)), calls)
        seccomp = [c[1] for c in calls if c[0] == "prctl" and c[1][0] == yara.PR_SET_SECCOMP]
        self.assertEqual(len(seccomp), 1)
        self.assertEqual((seccomp[0][1], seccomp[0][3:]), (yara.SECCOMP_MODE_FILTER, (0, 0)))
        self.assertIsInstance(seccomp[0][2], ctypes.c_void_p)                   # el puntero entero, no un int cortado
        self.assertEqual(seccomp[0][2].value, 0xABC)
        big = 0x7FFF12345678                                                    # una dirección de 64 bits de verdad
        calls, _exited = self.child(uid=uid, fprog=big)
        self.assertEqual([c[1][2].value for c in calls if c[0] == "prctl" and c[1][0] == yara.PR_SET_SECCOMP], [big])

    def test_y1_the_child_says_at_which_step_it_could_not_confine_itself(self):
        calls, exited = self.child(prctl_rc=lambda a: -1 if a[0] == yara.PR_SET_SECCOMP else 0)
        self.assertEqual(exited, [97])
        said = [c for c in calls if c[0] == "said"]
        self.assertEqual(said[0][1], 2)
        self.assertTrue(said[0][2].startswith("arx-yara-child: seccomp"))

        def launch(argv, pass_fds, preexec):
            yara._child_said[:] = ["seccomp (Bad address)"]
            return 97, ""
        with mock.patch.object(yara.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara, "files", lambda: list(self.rules)), \
                mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: 0), \
                mock.patch.object(yara.os, "uname", lambda: SimpleNamespace(machine="x86_64")), \
                mock.patch.object(yara, "free_uid", lambda: 1900000000), \
                mock.patch.object(yara, "_mountpoint", lambda: "/run/arx/yara-root"), \
                mock.patch.object(yara, "_launch", launch):
            self.assertIsNone(yara._system_yara(b"x"))
        self.assertIn("seccomp (Bad address)", yara.last_text())


def _seccomp(prog: bytes, nr: int, arch: int, arg0: int = 0, arg1: int = 0, arg2: int = 0) -> int:
    """El filtro de llamadas (BPF clásico) ejecutado sobre un seccomp_data."""
    end = ">" if arch == yara.AUDIT_ARCH["s390x"] else "<"
    data = struct.pack(f"{end}IIQ", nr, arch, 0) + struct.pack(f"{end}QQQ", arg0, arg1, arg2) + bytes(24)
    ins = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
    a, pc = 0, 0
    for _ in range(1000):
        code, jt, jf, k = ins[pc]
        pc += 1
        if code == 0x20:
            a = struct.unpack_from(f"{end}I", data, k)[0]
        elif code == 0x15:
            pc += jt if a == k else jf
        elif code == 0x35:
            pc += jt if a >= k else jf
        elif code == 0x45:
            pc += jt if a & k else jf
        elif code == 0x06:
            return k
        else:
            raise AssertionError(hex(code))
    raise AssertionError("no termina")


class Confinement(unittest.TestCase):
    """B1-B4: sin terminal, uid propio, el grupo muerto al acabar y el filtro de llamadas."""

    def test_b4_the_filter_by_architecture(self):
        f = yara.seccomp_filter()
        X86, ARM = yara.AUDIT_ARCH["x86_64"], yara.AUDIT_ARCH["aarch64"]
        eperm, allow, enosys = yara.SECCOMP_RET_ERRNO | 1, yara.SECCOMP_RET_ALLOW, yara.SECCOMP_RET_ERRNO | 38
        for arch, nr, arg0, want in ((X86, 0, 0, allow), (X86, 41, 0, eperm), (X86, 101, 0, eperm),      # read; socket; ptrace
                                     (X86, 310, 0, eperm), (X86, 57, 0, eperm), (X86, 29, 0, eperm),     # vm_readv; fork; shmget
                                     (X86, 425, 0, eperm), (X86, 272, 0, eperm),                         # io_uring; unshare
                                     (X86, 56, yara.CLONE_THREAD | 0x100, allow), (X86, 56, 0x11, eperm),   # clone
                                     (X86, 435, 0, enosys), (X86, 0x40000000 | 1, 0, eperm),             # clone3; x32
                                     (ARM, 63, 0, allow), (ARM, 198, 0, eperm), (ARM, 117, 0, eperm),    # read; socket
                                     (ARM, 220, yara.CLONE_THREAD, allow), (ARM, 220, 0, eperm),
                                     (0x40000003, 3, 0, eperm)):                                         # i386: todo
            self.assertEqual(_seccomp(f, nr, arch, arg0), want, (hex(arch), nr, arg0))

    def test_every_architecture_has_its_numbers(self):
        """Los de cada tabla del núcleo, y los mismos que usa el filtro del gate."""
        f = yara.seccomp_filter()
        eperm, allow, enosys = yara.SECCOMP_RET_ERRNO | 1, yara.SECCOMP_RET_ALLOW, yara.SECCOMP_RET_ERRNO | 38
        #                 read write socket socketcall fork unlink unlinkat mkdirat open openat
        tables = {"ppc64le": (3, 4, 326, 102, 2, 10, 292, 287, 5, 286), "s390x": (3, 4, 359, 102, 2, 10, 294, 289, 5, 288),
                  "riscv64": (63, 64, 198, None, None, None, 35, 34, None, 56)}
        for arch, (read, write, *no, opens, openat) in tables.items():
            n = yara.AUDIT_ARCH[arch]
            for nr in (read, write):
                self.assertEqual(_seccomp(f, nr, n), allow, (arch, nr))
            for nr in filter(None, no):
                self.assertEqual(_seccomp(f, nr, n), eperm, (arch, nr))
            for nr in (435, 437):
                self.assertEqual(_seccomp(f, nr, n), enosys, (arch, nr))
            for flags, want in ((0o2000000, allow), (0o1, eperm), (0o2, eperm), (0o101, eperm), (0o1000, eperm)):
                self.assertEqual(_seccomp(f, openat, n, 0, 0o1, flags), want, (arch, flags))
                if opens:
                    self.assertEqual(_seccomp(f, opens, n, 0o1, flags), want, (arch, flags))
        self.assertEqual(set(yara.AUDIT_ARCH), {a for a, v in gate.SECCOMP_ABIS.items() if v[0] & 0x80000000})
        for arch, number in yara.AUDIT_ARCH.items():
            other, _nr, calls = gate.SECCOMP_ABIS[arch]
            self.assertEqual((number, yara.CLONE_NR[arch]), (other, calls["clone"]))
            for name in ("fork", "vfork", "ptrace", "process_vm_readv", "process_vm_writev", "socket"):
                if name in calls:
                    self.assertEqual(_seccomp(f, calls[name], number), eperm, (arch, name))
            at = gate.CLONE_FLAGS_ARG.get(arch, 0)
            for flags, want in ((yara.CLONE_THREAD | 0x100, allow), (0x11, eperm)):
                self.assertEqual(_seccomp(f, calls["clone"], number, *([0] * at + [flags])), want, (arch, flags))

    def test_b7_nothing_is_created_or_changed_by_its_path_and_files_open_only_to_read(self):
        f = yara.seccomp_filter()
        X86, ARM = yara.AUDIT_ARCH["x86_64"], yara.AUDIT_ARCH["aarch64"]
        eperm, allow, enosys = yara.SECCOMP_RET_ERRNO | 1, yara.SECCOMP_RET_ALLOW, yara.SECCOMP_RET_ERRNO | 38
        O_RDONLY_CLOEXEC, O_WRONLY, O_RDWR, O_CREAT, O_TRUNC = 0o2000000, 0o1, 0o2, 0o100, 0o1000
        for nr, a1, a2, want in ((257, 0, O_RDONLY_CLOEXEC, allow), (257, 0, O_WRONLY, eperm),     # openat
                                 (257, 0, O_RDWR, eperm), (257, 0, O_CREAT, eperm), (257, 0, O_TRUNC, eperm),
                                 (257, O_CREAT, 0, allow),                                    # la ruta, no banderas
                                 (2, O_RDONLY_CLOEXEC, 0, allow), (2, O_CREAT | O_WRONLY, 0, eperm),   # open
                                 (85, 0, 0, eperm), (83, 0, 0, eperm), (258, 0, 0, eperm),     # creat, mkdir(at)
                                 (263, 0, 0, eperm), (264, 0, 0, eperm), (316, 0, 0, eperm),   # unlinkat, rename*
                                 (265, 0, 0, eperm), (266, 0, 0, eperm), (259, 0, 0, eperm),   # linkat, symlinkat, mknodat
                                 (76, 0, 0, eperm), (268, 0, 0, eperm), (260, 0, 0, eperm),    # truncate, fchmodat, fchownat
                                 (280, 0, 0, eperm), (188, 0, 0, eperm), (161, 0, 0, eperm),   # utimensat, setxattr, chroot
                                 (437, 0, 0, enosys), (0, 0, 0, allow), (1, 0, 0, allow)):     # openat2; read, write
            self.assertEqual(_seccomp(f, nr, X86, 0, a1, a2), want, ("x86_64", nr, a1, a2))
        for nr, a2, want in ((56, O_RDONLY_CLOEXEC, allow), (56, O_WRONLY | O_CREAT, eperm), (56, O_RDWR, eperm),
                             (34, 0, eperm), (35, 0, eperm), (37, 0, eperm), (276, 0, eperm), (45, 0, eperm),
                             (53, 0, eperm), (88, 0, eperm), (5, 0, eperm), (51, 0, eperm), (40, 0, eperm),
                             (437, 0, enosys), (63, 0, allow), (64, 0, allow)):
            self.assertEqual(_seccomp(f, nr, ARM, 0, 0, a2), want, ("aarch64", nr, a2))

    def test_b7_its_root_has_the_system_programs_its_rules_and_the_file_and_nothing_else(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        cache = os.path.join(tmp, "ld.so.cache")
        with open(cache, "wb") as f:
            f.write(b"cache")
        kinds = {"/usr": 0o040755, "/bin": 0o120777, "/lib": 0o120777, "/sbin": 0o040755}

        def lstat(p):
            if p not in kinds:
                raise FileNotFoundError(p)
            return SimpleNamespace(st_mode=kinds[p])
        with mock.patch.object(yara.os, "lstat", lstat), \
                mock.patch.object(yara.os, "readlink", lambda p: "usr" + p), \
                mock.patch.object(yara.os.path, "realpath", lambda p: p), \
                mock.patch.object(yara, "LOADER_FILES", (cache, os.path.join(tmp, "no-esta"))):
            plan = yara.root_plan("/usr/bin/yara", [b"rule a {}", b"rule b {}"], b"muestra")
            other = yara.root_plan("/opt/yara/bin/yara", [], b"")
        self.assertEqual(plan["entries"], [("dir", "/usr", None), ("link", "/bin", "usr/bin"),
                                           ("dir", "/sbin", None), ("link", "/lib", "usr/lib"),
                                           ("file", cache, b"cache"), ("file", "/r0.yar", b"rule a {}"),
                                           ("file", "/r1.yar", b"rule b {}"), ("file", "/target", b"muestra")])
        self.assertEqual((plan["rules"], plan["target"]), (["/r0.yar", "/r1.yar"], "/target"))
        self.assertGreaterEqual(plan["size"], 5 + 18 + 7)
        self.assertIn(("dir", "/opt/yara", None), other["entries"])          # yara fuera de /usr: su carpeta

    def test_b7_the_root_is_built_read_only_and_entered(self):
        mnt = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, mnt, True)
        plan = {"entries": [("dir", "/usr", None), ("link", "/bin", "usr/bin"), ("file", "/etc/ld.so.cache", b"c"),
                            ("file", "/r0.yar", b"rule a {}"), ("file", "/target", b"muestra")], "size": 4096}
        mounts, entered = [], []
        libc = SimpleNamespace(mount=lambda *a: mounts.append(a) or 0)
        with mock.patch.object(yara.os, "chroot", lambda p: entered.append(("chroot", p))), \
                mock.patch.object(yara.os, "chdir", lambda p: entered.append(("chdir", p))):
            yara._build_root(plan, libc, mnt)
        ro = yara.MS_REMOUNT | yara.MS_BIND | yara.MS_RDONLY | yara.MS_NOSUID | yara.MS_NODEV
        self.assertEqual(mounts[0][:4], (b"arx-yara", mnt.encode(), b"tmpfs", yara.MS_NOSUID | yara.MS_NODEV))
        self.assertIn(b"size=4096", mounts[0][4])
        self.assertEqual(mounts[1:3], [(b"/usr", f"{mnt}/usr".encode(), None, yara.MS_BIND | yara.MS_REC, None),
                                       (None, f"{mnt}/usr".encode(), None, ro, None)])
        self.assertEqual(mounts[-1], (None, mnt.encode(), None, ro, None))   # toda la raíz, de solo lectura
        self.assertEqual(entered, [("chroot", mnt), ("chdir", "/")])
        self.assertEqual(os.readlink(f"{mnt}/bin"), "usr/bin")
        with open(f"{mnt}/target", "rb") as f:
            self.assertEqual(f.read(), b"muestra")
        self.assertEqual(os.stat(f"{mnt}/r0.yar").st_mode & 0o777, 0o444)
        self.assertTrue(os.path.isfile(f"{mnt}/etc/ld.so.cache"))
        libc = SimpleNamespace(mount=lambda *a: -1)
        with self.assertRaises(OSError):
            yara._build_root(plan, libc, mnt)

    def test_b7_the_mount_point_is_an_empty_folder_of_root_only(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        with mock.patch.dict(os.environ, {"ARX_RUN_DIR": tmp}):
            mnt = yara._mountpoint()
            self.assertEqual(mnt, os.path.join(tmp, "yara-root"))
            self.assertEqual(os.stat(mnt).st_mode & 0o777, 0o700)
            os.chmod(mnt, 0o777)
            self.assertIsNone(yara._mountpoint())                             # otro puede escribir en ella
            os.rmdir(mnt)
            os.symlink(tmp, mnt)
            self.assertIsNone(yara._mountpoint())                             # un enlace

    def test_b2_the_uid_is_one_nobody_uses(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        busy = yara.UID_LO + 5
        os.makedirs(os.path.join(tmp, "1"))
        with open(os.path.join(tmp, "1", "status"), "w") as f:
            f.write(f"Name:\tx\nUid:\t{busy}\t{busy}\t{busy}\t{busy}\nGid:\t0\t0\t0\t0\n")
        self.assertIn(busy, yara._uids_in_use(tmp))
        picks = iter([5, 6, 7, 8])
        with mock.patch("secrets.randbelow", lambda n: next(picks)), \
                mock.patch.object(yara, "_ranges", lambda p: [(yara.UID_LO + 6, yara.UID_LO + 7)]), \
                mock.patch("pwd.getpwuid", lambda u: (_ for _ in ()).throw(KeyError(u)) if u != yara.UID_LO + 7
                           else object()):
            self.assertEqual(yara.free_uid(tmp), yara.UID_LO + 8)             # 5 en uso, 6 en subuid, 7 con cuenta
        with mock.patch("secrets.randbelow", lambda n: 5):
            self.assertIsNone(yara.free_uid(tmp, tries=3))

    def test_b1_b3_the_child_has_no_terminal_its_own_session_and_dies_with_its_group(self):
        import sys as _sys
        code = "import os, sys; print(sys.stdin.read() == '', os.getsid(0) == os.getpid(), flush=True)"
        rc, out = yara._launch([_sys.executable, "-c", code], (), None)
        self.assertEqual((rc, out.split()), (0, ["True", "True"]))
        with mock.patch.object(yara, "YARA_TIMEOUT_S", 0.3):
            t0 = __import__("time").monotonic()
            rc, _out = yara._launch([_sys.executable, "-c", "import time; time.sleep(30)"], (), None)
        self.assertIsNone(rc)                                                  # el plazo
        self.assertLess(__import__("time").monotonic() - t0, 10)
        kill = []
        real = yara.os.killpg
        with mock.patch.object(yara.os, "killpg", lambda pg, s: kill.append(pg) or real(pg, s)):
            rc, _out = yara._launch([_sys.executable, "-c", "pass"], (), None)
        self.assertEqual((rc, len(kill)), (0, 1))                              # también si acabó bien


class WhatYaraSees(unittest.TestCase):
    """B5 y B6, dentro de arx scan."""

    def analyze(self, raw: bytes, meta: dict, why=None, own=()):
        seen = {}

        def hits(data, size, path=None):
            seen.update(data=data, size=size)
            return list(own)
        with mock.patch("arx.modules.fsworker.stat", lambda path, follow=True: {"mode": 0o100644}), \
                mock.patch("arx.modules.fsworker.sample", lambda path, h, t: (meta, raw)), \
                mock.patch.object(yara, "hits", hits), mock.patch.object(yara, "files", lambda: ["r.yar"]), \
                mock.patch.object(yara, "last", lambda: {"engine": "own", "why": why}):
            rep = sandbox._analyze("/x", with_yara=True)
        return rep, seen

    def test_b6_a_whole_read_is_the_file_byte_for_byte(self):
        head = b"A" * (sandbox.MAX_READ - 3) + b"PAT"
        tail = b"TERN" + b"B" * 96
        rep, seen = self.analyze(head + tail, {"head": len(head), "size": len(head) + len(tail), "sha256": "0" * 64})
        self.assertEqual(seen["data"], head + tail)                            # el patrón que cruza los 5 MiB, entero
        self.assertEqual((len(seen["data"]), seen["size"]), (len(head) + len(tail),) * 2)   # y filesize
        rep, seen = self.analyze(head + tail, {"head": len(head), "size": 10 * len(head), "sha256": None})
        self.assertEqual(seen["data"], head + b"\n" + tail)                    # con un hueco, el separador

    def test_b5_yara_killed_or_out_of_time_is_unknown_unless_the_own_engine_already_hits(self):
        raw = b"hola"
        meta = {"head": 4, "size": 4, "sha256": "0" * 64}
        for why in ("killed", "timeout"):
            rep, _seen = self.analyze(raw, meta, why=why)
            self.assertEqual(rep["verdict"], "unknown", why)
        rep, _seen = self.analyze(raw, meta, why="killed",
                                  own=[{"rule": "yara:r", "sev": "malicious", "why": "regla YARA r"}])
        self.assertEqual(rep["verdict"], "malicious")
        rep, _seen = self.analyze(raw, meta, why="failed")
        self.assertNotEqual(rep.get("rules_incomplete"), True)


class RemainingYara(unittest.TestCase):
    """Remates de yara: el nombre de una regla también tras un comentario (y uno que no se reconoce no se tira), las
    reglas con include (dentro de lo guardado; lo de antes, nunca «limpio») y con qué motor se juzga (doctor)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": os.path.join(self.d, "config"),
                                         "ARX_STATE_DIR": os.path.join(self.d, "state")})
        p.start()
        self.addCleanup(p.stop)

    def write(self, name, text):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_names_after_comments_count_and_an_unknown_one_is_not_dropped(self):
        text = (b"rule /* c */ uno { condition: true }\nprivate rule // c\n dos : t { condition: true }\n"
                b"rule/**/tres { condition: true }\n")
        self.assertEqual(yara.rule_names(text), {"uno", "dos", "tres"})
        self.assertEqual([r.name for r in yara.parse(text.decode())], ["uno", "dos", "tres"])
        rules = self.write("a.yar", text.decode())
        seen = {}

        def launch(argv, pass_fds, preexec, out="n0:tres /target\n"):
            return 0, seen.get("out", out)
        with mock.patch.object(yara.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara, "files", lambda: [rules]), \
                mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: 0), \
                mock.patch.object(yara.os, "uname", lambda: SimpleNamespace(machine="x86_64")), \
                mock.patch.object(yara, "free_uid", lambda: 1900000000), \
                mock.patch.object(yara, "_mountpoint", lambda: "/run/arx/yara-root"), \
                mock.patch.object(yara, "_launch", launch):
            self.assertEqual([h["rule"] for h in yara._system_yara(b"x")], ["yara:tres"])
            seen["out"] = "n0:tres /target\nn0:cuatro /target\n"
            self.assertIsNone(yara._system_yara(b"x"))                         # no se tira: juzga el motor propio
        self.assertEqual(yara.last()["why"], "unmatched")
        self.assertIn("no encuentra en su fichero", yara.last_text())

    def test_include_goes_inside_what_is_stored(self):
        os.makedirs(os.path.join(self.d, "sub"))
        self.write("sub/otra.yar", 'rule incluida { strings: $a = "dentro" condition: $a }\n')
        main = self.write("main.yar", '// include "nada.yar" en un comentario no cuenta\ninclude "sub/otra.yar"\n'
                                      'rule principal { condition: true }\n')
        got = yara.import_path(main)
        self.assertEqual(got, [(main, None, 2)])
        with open(yara.files()[0]) as f:
            stored = f.read()
        self.assertEqual(yara.includes(stored), [])
        self.assertIn("rule incluida", stored)
        self.assertEqual(yara.stored_includes(), [])
        loop = self.write("loop.yar", 'include "loop.yar"\nrule l { condition: true }\n')
        self.assertIn("vuelve a incluirse", yara.import_path(loop)[0][1])
        gone = self.write("gone.yar", 'include "no-esta.yar"\nrule g { condition: true }\n')
        self.assertIn("no se puede leer", yara.import_path(gone)[0][1])

    def test_a_stored_include_from_before_is_never_clean(self):
        os.makedirs(yara.rules_dir(), exist_ok=True)
        with open(yara.rules_dir() / "viejo.yar", "w") as f:
            f.write('include "otra.yar"\nrule v { condition: false }\n')
        self.assertEqual(len(yara.stored_includes()), 1)
        with mock.patch.object(yara.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: 0), \
                mock.patch.object(yara.os, "uname", lambda: SimpleNamespace(machine="x86_64")), \
                mock.patch.object(yara, "free_uid", lambda: 1900000000), \
                mock.patch.object(yara, "_mountpoint", lambda: "/run/arx/yara-root"), \
                mock.patch.object(yara, "_launch", side_effect=AssertionError):
            self.assertIsNone(yara._system_yara(b"x"))                         # ni se lanza
        self.assertEqual(yara.last()["why"], "include")
        with mock.patch("arx.modules.fsworker.stat", lambda path, follow=True: {"mode": 0o100644}), \
                mock.patch("arx.modules.fsworker.sample",
                           lambda path, h, t: ({"head": 4, "size": 4, "sha256": "0" * 64}, b"hola")), \
                mock.patch.object(yara.runcmd, "tool", lambda name: None):
            rep = sandbox._analyze("/x", with_yara=True)                       # sin el programa: igual
        self.assertEqual(rep["verdict"], "unknown")

    def test_the_cli_says_what_was_inlined_and_marks_what_is_not(self):
        from arx.modules import yara_cli
        self.write("otra.yar", "rule incluida { condition: true }\n")
        main = self.write("main.yar", 'include "otra.yar"\nrule principal { condition: true }\n')
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch("arx.accounts.exist", lambda: False):
            yara_cli.run(SimpleNamespace(yara_cmd="import", path=main))
        self.assertIn("se copió dentro", buf.getvalue())
        self.assertIn("otra.yar", buf.getvalue())
        with open(yara.rules_dir() / "viejo.yar", "w") as f:
            f.write('include "x.yar"\nrule v { condition: true }\n')
        buf = io.StringIO()
        with redirect_stdout(buf):
            yara_cli.run(SimpleNamespace(yara_cmd="list"))
        self.assertIn("usa include", buf.getvalue())

    def test_doctor_says_which_engine_judges(self):
        from arx.modules import doctor
        self.assertIn("no hay reglas YARA", doctor.check_yara({})["detail"])
        os.makedirs(yara.rules_dir(), exist_ok=True)
        with open(yara.rules_dir() / "a.yar", "w") as f:
            f.write("rule a { condition: true }\n")
        with mock.patch.object(doctor.runcmd, "tool", lambda name: None):
            c = doctor.check_yara({})
        self.assertEqual(c["status"], doctor.OK)
        self.assertIn("motor propio", c["detail"])
        with mock.patch.object(doctor.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara, "confinement_problem", lambda: "aquí no se le deja montar"):
            c = doctor.check_yara({})
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("aquí no se le deja montar", c["detail"])
        with mock.patch.object(doctor.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara, "confinement_problem", lambda: None):
            c = doctor.check_yara({})
        self.assertEqual(c["status"], doctor.OK)
        self.assertIn("juzgados por el programa yara", c["detail"])
        with open(yara.rules_dir() / "viejo.yar", "w") as f:
            f.write('include "x.yar"\nrule v { condition: true }\n')
        self.assertEqual(doctor.check_yara({})["status"], doctor.WARN)

    def test_the_confinement_problem_says_why(self):
        with mock.patch.object(yara.os, "geteuid", lambda: 1000):
            self.assertIn("root", yara.confinement_problem())
        fail = SimpleNamespace(returncode=1, stderr="unshare: unshare failed: Operation not permitted\n")
        with mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: 0), \
                mock.patch.object(yara.os, "uname", lambda: SimpleNamespace(machine="aarch64")), \
                mock.patch.object(yara, "free_uid", lambda: 1900000000), \
                mock.patch.object(yara, "_mountpoint", lambda: "/run/arx/yara-root"), \
                mock.patch.object(yara.runcmd, "tool", lambda name: f"/usr/bin/{name}"), \
                mock.patch.object(yara.runcmd, "run", lambda argv, **k: fail):
            self.assertIn("Operation not permitted", yara.confinement_problem())
        with mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: 0), \
                mock.patch.object(yara.os, "uname", lambda: SimpleNamespace(machine="aarch64")), \
                mock.patch.object(yara, "free_uid", lambda: 1900000000), \
                mock.patch.object(yara, "_mountpoint", lambda: "/run/arx/yara-root"), \
                mock.patch.object(yara.runcmd, "tool", lambda name: f"/usr/bin/{name}"), \
                mock.patch.object(yara.runcmd, "run", lambda argv, **k: SimpleNamespace(returncode=0, stderr="")):
            self.assertIsNone(yara.confinement_problem())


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

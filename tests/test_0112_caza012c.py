"""0.1.2 · rev-caza-012c: el programa yara juzga los bytes que leyó Arx, por descriptor, en una sola pasada y sin
privilegios (Y1); en la consola, un código que no vale espera lo mismo que una clave que no vale, por el mismo turno
(P1).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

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

    def run_with(self, result, euid=0, uid=1900000000, arch="x86_64"):
        seen = {}

        def launch(argv, pass_fds, preexec):
            seen.update(argv=argv, pass_fds=pass_fds, preexec=preexec)
            if isinstance(result, BaseException):
                raise result
            return result
        with mock.patch.object(yara.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara, "files", lambda: list(self.rules)), \
                mock.patch.object(yara.os, "memfd_create", create=True), \
                mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: euid), \
                mock.patch.object(yara.os, "uname", lambda: SimpleNamespace(machine=arch)), \
                mock.patch.object(yara, "free_uid", lambda: uid), \
                mock.patch.object(yara, "_memfd", self.memfd), \
                mock.patch.object(yara, "_launch", launch):
            return yara._system_yara(b"lo que leyo Arx"), seen

    def test_y1_yara_judges_the_bytes_arx_read_by_descriptor_in_one_run_without_privileges(self):
        with mock.patch.object(yara, "_LIBC", []):
            hits, seen = self.run_with((0, "n1:r /proc/self/fd/9\nn7:fuera /proc/self/fd/9\nbasura\n"))
            self.assertTrue(yara._LIBC)                                         # la libc, cargada en el padre
        argv = seen["argv"]
        target = self.made[-1]
        self.assertEqual(target[:2], ("arx-yara-target", b"lo que leyo Arx"))   # los bytes que leyó Arx…
        self.assertEqual(argv[-1], f"/proc/self/fd/{target[2]}")               # …por su descriptor, no la ruta
        self.assertEqual(argv[3:5], [f"n0:/proc/self/fd/{self.made[0][2]}", f"n1:/proc/self/fd/{self.made[1][2]}"])
        self.assertIn("--print-namespace", argv)
        self.assertEqual(set(seen["pass_fds"]), {m[2] for m in self.made})
        self.assertTrue(callable(seen["preexec"]))                             # el hijo sin privilegios
        # b08: n1 es el segundo fichero; un espacio que no es de ninguno no cuenta
        self.assertEqual(hits, [{"rule": "yara:r", "sev": "malicious", "why": "regla YARA r (b.yar)"}])
        self.assertEqual(yara.last()["engine"], "system")
        for _n, _d, fd in self.made:                                            # los descriptores, cerrados
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_y1_without_root_or_when_it_cannot_drop_privileges_the_own_engine_judges_and_says_so(self):
        hits, seen = self.run_with((0, ""), euid=1000)
        self.assertIsNone(hits)
        self.assertEqual(seen, {})                                              # ni se lanza
        self.assertIn("no se pudo ejecutar sin privilegios", yara.last_text())
        for kw in ({"uid": None}, {"arch": "riscv64"}):                         # sin uid libre; otra arquitectura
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
              loaded=True):
        """El hijo con todo lo del sistema simulado: lo que hace, en orden, y si sale con 97."""
        calls = []
        libc = mock.Mock()
        libc.unshare.side_effect = lambda flags: calls.append(("unshare", flags)) or unshare_rc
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
                mock.patch.object(yara.os, "_exit", _exit):
            try:
                yara._child(uid, parent, 0xABC)()
            except SystemExit:
                pass
        return calls, exited

    def test_y1_the_unprivileged_child_runs_nothing_if_it_cannot_leave_root(self):
        for kw in ({"unshare_rc": -1}, {"loaded": False},                       # sin espacios propios; sin libc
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
        self.assertEqual(calls[0], ("unshare", yara.CLONE_NEWNET | yara.CLONE_NEWIPC))   # B4: sin red ni IPC
        limits = {c[1]: c[2] for c in calls if c[0] == "rlimit"}
        self.assertEqual(limits, {resource.RLIMIT_CPU: (yara.YARA_CPU_S, yara.YARA_CPU_S),          # b05
                                  resource.RLIMIT_AS: (yara.YARA_MEM_MB << 20, yara.YARA_MEM_MB << 20),
                                  resource.RLIMIT_FSIZE: (0, 0), resource.RLIMIT_CORE: (0, 0),     # b04
                                  resource.RLIMIT_NPROC: (yara.YARA_NPROC, yara.YARA_NPROC)})      # B2: uid propio
        names = [c[0] if c[0] != "prctl" else c[1][0] for c in calls]
        self.assertEqual(names[-6:], [yara.PR_SET_NO_NEW_PRIVS, "setgroups", "setresgid", "setresuid",
                                      yara.PR_SET_PDEATHSIG, yara.PR_SET_SECCOMP])   # la muerte, tras el uid
        self.assertIn(("setresuid", (uid, uid, uid)), calls)
        self.assertIn(("prctl", (yara.PR_SET_SECCOMP, yara.SECCOMP_MODE_FILTER, 0xABC, 0, 0)), calls)


def _seccomp(prog: bytes, nr: int, arch: int, arg0: int = 0) -> int:
    """El filtro de llamadas (BPF clásico) ejecutado sobre un seccomp_data."""
    data = struct.pack("<IIQ", nr, arch, 0) + struct.pack("<Q", arg0) + bytes(40)
    ins = [struct.unpack_from("<HBBI", prog, i) for i in range(0, len(prog), 8)]
    a, pc = 0, 0
    for _ in range(1000):
        code, jt, jf, k = ins[pc]
        pc += 1
        if code == 0x20:
            a = struct.unpack_from("<I", data, k)[0]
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

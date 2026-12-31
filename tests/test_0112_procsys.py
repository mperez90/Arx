"""0.1.2 · procsys: qué claves de /proc/sys lee y repone Arx, con qué valores y qué contesta cuando una no queda. Y la
guardiana de los montajes sueltos: solo procsys pide uno, y solo de proc.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import errno  # noqa: E402
import glob  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import binfmt, procsys  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
FTRACE, JIT = "kernel/ftrace_enabled", "net/core/bpf_jit_enable"


class Tree(unittest.TestCase):
    """Un /proc de mentira en un temporal; sin procfs propio, como cuando el núcleo no lo da."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-procsys-")
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, v in {FTRACE: "0\n", JIT: "2\n", "kernel/ostype": "Linux\n"}.items():
            p = os.path.join(self.d, "sys", k)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="ascii", newline="\n") as f:
                f.write(v)
        no = mock.patch.object(procsys, "mount_detached", side_effect=OSError(errno.EPERM, "x"))
        no.start()
        self.addCleanup(no.stop)
        kind = mock.patch.object(procsys.cgroupfs, "fstype", return_value=procsys.PROC_SUPER_MAGIC)
        self.kind = kind.start()
        self.addCleanup(kind.stop)
        self.p = procsys.ProcSys(self.d)
        self.addCleanup(self.p.close)

    def failing(self, e):
        return mock.patch.object(procsys.os, "pwrite", side_effect=OSError(e, "x"))


class Reading(Tree):
    def test_reads_a_key_with_dots_or_slashes(self):
        self.assertEqual(self.p.read("kernel.ftrace_enabled"), "0")
        self.assertEqual(self.p.read(FTRACE), "0")
        self.assertEqual(self.p.read("kernel/ostype"), "Linux")

    def test_a_missing_key_says_so(self):
        self.assertEqual(self.p.probe("kernel/pid_max"), (None, "missing"))
        self.assertIsNone(self.p.read("kernel/pid_max"))

    def test_a_key_stays_below_sys(self):
        self.assertEqual(self.p.probe("kernel/../../sys/kernel/ostype"), (None, "EINVAL"))

    def test_another_filesystem_in_the_key_is_not_read(self):
        self.p.open()
        self.kind.return_value = 0x01021994
        self.assertEqual(self.p.probe(FTRACE), (None, "ENXIO"))

    def test_another_filesystem_on_proc_is_not_used(self):
        self.kind.return_value = 0x01021994
        p = procsys.ProcSys(self.d)
        self.assertFalse(p.open())
        self.assertEqual((p.fd, p.why), (None, "not procfs"))
        self.assertEqual(p.probe(FTRACE), (None, "ENXIO"))


class Writing(Tree):
    def test_writes_and_reads_back(self):
        self.assertEqual(self.p.write("kernel.ftrace_enabled", 1), (True, "1", None))
        self.assertEqual(self.p.read(FTRACE), "1")

    def test_only_the_values_each_key_takes(self):
        for key, value in ((FTRACE, "0"), (FTRACE, "2"), (FTRACE, ""), (JIT, "0"), (JIT, "3"), ("kernel/pid_max", "0"),
                           ("kernel/pid_max", "-1"), ("kernel/pid_max", "x"), ("kernel/pid_max", str(1 << 63))):
            with self.subTest(key=key, value=value):
                r = self.p.write(key, value)
                self.assertEqual((r.ok, r.why), (False, "value"))
        self.assertEqual((self.p.read(FTRACE), self.p.read(JIT)), ("0", "2"))

    def test_both_values_of_the_jit(self):
        self.assertTrue(self.p.write(JIT, "1").ok)
        self.assertTrue(self.p.write(JIT, "2").ok)

    def test_only_the_keys_of_the_list(self):
        for key in ("kernel/ostype", "kernel/core_pattern", "kernel/../kernel/ftrace_enabled", ""):
            with self.subTest(key=key):
                self.assertEqual(self.p.write(key, "1"), (False, None, "key"))
                self.assertEqual(self.p.hold(key), "key")
        self.assertEqual(self.p.read("kernel/ostype"), "Linux")

    def test_why_it_did_not_stay(self):
        for e, why in ((errno.EPERM, "refused"), (errno.EACCES, "refused"), (errno.ENODEV, "broken"),
                       (errno.EROFS, "readonly"), (errno.EINVAL, "EINVAL")):
            with self.subTest(e=e), self.failing(e):
                self.assertEqual(self.p.write(JIT, "1"), (False, "2", why))
        with mock.patch.object(procsys.os, "pwrite", return_value=2):
            self.assertEqual(self.p.write(JIT, "1"), (False, "2", "kept"))
        self.assertEqual(self.p.write("kernel/pid_max", 5), (False, None, "missing"))

    def test_a_value_that_already_was_there_counts(self):
        with self.failing(errno.EROFS):
            self.assertEqual(self.p.write(JIT, "2"), (True, "2", None))

    def test_a_held_key_keeps_one_descriptor(self):
        self.assertIsNone(self.p.hold(JIT))
        fd = self.p.held[JIT]
        self.p.write(JIT, "1")
        self.assertIsNone(self.p.hold(JIT))
        self.assertEqual((self.p.held, self.p.read(JIT)), ({JIT: fd}, "1"))
        self.p.close()
        self.assertEqual((self.p.held, self.p.fd), ({}, None))
        with self.assertRaises(OSError):
            os.fstat(fd)


class Own(Tree):
    def test_its_own_procfs_once(self):
        fds = []

        def give(fs):
            self.assertEqual(fs, "proc")
            fds.append(os.open(self.d, os.O_RDONLY))
            return fds[-1]
        with mock.patch.object(procsys, "mount_detached", side_effect=give):
            p = procsys.ProcSys("/no/such/proc")
            self.addCleanup(p.close)
            self.assertTrue(p.open())
            self.assertEqual((p.read(FTRACE), p.write(FTRACE, "1").ok, p.why), ("0", True, None))
            self.assertTrue(p.open())
        self.assertEqual(len(fds), 1)

    def test_without_it_uses_the_one_it_sees_and_says_why(self):
        self.assertFalse(self.p.open())
        self.assertEqual((self.p.own, self.p.why), (False, "refused"))
        self.assertEqual(self.p.read(FTRACE), "0")

    def test_one_per_process(self):
        with mock.patch.object(procsys, "_mine", [None]):
            a = procsys.mine()
            self.assertIs(procsys.mine(), a)
            a.pid = -1                    # el de otro proceso (tras un fork)
            self.assertIsNot(procsys.mine(), a)

    def test_the_module_functions_use_it(self):
        with mock.patch.object(procsys, "_mine", [self.p]):
            self.assertEqual(procsys.read(FTRACE), "0")
            self.assertEqual(procsys.probe("kernel/pid_max"), (None, "missing"))
            self.assertTrue(procsys.write(FTRACE, "1").ok)
            self.assertEqual(procsys.status(), {"own": False, "why": "refused"})

    def test_from_several_threads(self):
        bad = []

        def work():
            for _ in range(50):
                if not self.p.write(JIT, "1").ok or self.p.read(JIT) != "1":
                    bad.append(1)
        ts = [threading.Thread(target=work) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual((bad, len(self.p.held)), ([], 1))


class Detached(unittest.TestCase):
    """Quién monta: solo procsys, y solo proc (una instancia nueva de otro sistema de ficheros comparte sus opciones con
    las del servidor)."""

    def test_only_proc(self):
        for fs in ("cgroup2", "cgroup", "sysfs", "bpf", "tmpfs", ""):
            with self.subTest(fs=fs), mock.patch.object(procsys, "_call") as call:
                with self.assertRaises(ValueError):
                    procsys.mount_detached(fs)
                call.assert_not_called()
        self.assertEqual(procsys.MOUNTABLE, ("proc", "tracefs", "debugfs"))

    def test_the_four_steps(self):
        calls = []

        def call(nr, *args):
            calls.append((nr, [getattr(a, "value", a) for a in args]))
            return {430: 70, 431: 0, 432: 71}[nr]
        with mock.patch.object(procsys, "_call", side_effect=call), mock.patch.object(procsys.sys, "platform", "linux"), \
                mock.patch.object(procsys.platform, "machine", return_value="x86_64"), \
                mock.patch.object(procsys.os, "close") as close:
            self.assertEqual(procsys.mount_detached("proc"), 71)
        self.assertEqual(calls, [(430, [b"proc", 1]), (431, [70, 6, None, None, 0]), (432, [70, 1, 0x2 | 0x4 | 0x8])])
        close.assert_called_once_with(70)

    def test_another_machine_has_no_numbers(self):
        with mock.patch.object(procsys.sys, "platform", "linux"), \
                mock.patch.object(procsys.platform, "machine", return_value="riscv64"), self.assertRaises(OSError) as e:
            procsys.mount_detached("proc")
        self.assertEqual(e.exception.errno, errno.ENOSYS)

    def test_nothing_else_in_arx_makes_one(self):
        numbers = set(range(428, 434))    # open_tree, move_mount, fsopen, fsconfig, fsmount, fspick
        known = {("cgroupfs.py", 428),    # open_tree de lo que ya está montado: el mismo superbloque
                 ("cgroupfs.py", 431), ("cgroupfs.py", 433),   # fspick y fsconfig: las opciones del que ya está montado
                 *((os.path.join("modules", "binfmt.py"), n) for n in (430, 431, 432))}   # el de binfmt_misc, y ningún otro
        self.assertEqual(binfmt.NAME, "binfmt_misc")
        # la raíz de YARA: un tmpfs vacío que monta el hijo en su propio espacio de montajes, y lo que da a mount(2) su `mount`
        typed = {(os.path.join("modules", "yara.py"), kind) for kind in (b"tmpfs", "fstype")}
        # verify-disk: el disco que se examina, solo lectura, en su propio espacio de montajes; y quien se lo pide a su `mount`
        typed |= {(os.path.join("modules", "coldfs.py"), kind) for kind in ("fs", "extra")}
        # una versión de recuperación de ZFS: una instantánea que ya existe, siempre de solo lectura
        typed |= {(os.path.join("modules", "snapkeep.py"), b"zfs")}
        # las terminales propias de una sala, en su espacio de montajes
        typed |= {(os.path.join("modules", "custodyroom.py"), b"devpts")}
        bad = []
        for path in glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True):
            rel = os.path.relpath(path, SRC)
            with open(path, encoding="utf-8", newline="\n") as f:
                tree = ast.parse(f.read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Assign) and rel != os.path.join("modules", "procsys.py"):
                    named = [t for x in n.targets for t in (x.elts if isinstance(x, ast.Tuple) else [x])]
                    vals = n.value.elts if isinstance(n.value, ast.Tuple) else [n.value]
                    bad += [(rel, n.lineno) for t, v in zip(named, vals) if isinstance(t, ast.Name)
                            and t.id.startswith("SYS_") and isinstance(v, ast.Constant) and v.value in numbers
                            and (rel, v.value) not in known]
                if not isinstance(n, ast.Call):
                    continue
                name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
                # tracewatch lee en un montaje suyo las listas de tracefs y debugfs, que son una sola instancia en todo el núcleo
                single = ("tracefs", "debugfs") if rel == os.path.join("modules", "tracewatch.py") else ("proc",)
                if name == "mount_detached" and not (n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value in single):
                    bad.append((rel, n.lineno))
                if name == "mount" and len(n.args) >= 3 and not (isinstance(n.args[2], ast.Constant)
                                                                 and n.args[2].value is None):
                    kind = n.args[2].value if isinstance(n.args[2], ast.Constant) else getattr(n.args[2], "id", "?")
                    if (rel, kind) not in typed:
                        bad.append((rel, n.lineno))   # mount(2) con un tipo: un superbloque nuevo
                if name == "syscall" and n.args and any(isinstance(c, ast.Constant) and c.value in numbers
                                                        for c in ast.walk(n.args[0])):
                    bad.append((rel, n.lineno))
            for n in ast.walk(tree):
                if isinstance(n, ast.List) and n.elts and isinstance(n.elts[0], ast.Constant) \
                        and n.elts[0].value == "mount" and any(isinstance(e, ast.Constant) and e.value == "-t"
                                                               for e in n.elts):
                    bad.append((rel, n.lineno))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()

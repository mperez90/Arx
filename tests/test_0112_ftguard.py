"""0.1.2 · ftguard: los interruptores del núcleo que usan los programas de Arx (net.core.bpf_jit_enable y
kernel.ftrace_enabled). Antes de cada carga y en cada vuelta quedan puestos; si uno no queda, ese programa no se carga,
el gate sigue y se dice en crítico. Todas las cargas pasan por la misma comprobación.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import contextlib  # noqa: E402
import ctypes  # noqa: E402
import errno  # noqa: E402
import glob  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, bpflsm, doctor, ftguard, gate, guard, kshield, logchain, ownprogs, procsys, selfprotect  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
JIT, FTRACE = ftguard.JIT_KEY, ftguard.FTRACE_KEY
KPROBE, RAW_TP, LSM, TRACING = 2, 17, 29, 26


class Kernel(unittest.TestCase):
    """Un /proc/sys de mentira: `keys` son sus valores; `stuck`, las que no se dejan escribir (con su porqué)."""

    def setUp(self):
        self.keys = {JIT: "1", FTRACE: "1"}
        self.stuck: dict[str, str] = {}
        self.writes: list[tuple[str, str]] = []
        self.reads: list[str] = []
        self.clock = 1000.0
        for target, fn in ((procsys, "probe"), (procsys, "read"), (procsys, "write")):
            p = mock.patch.object(target, fn, getattr(self, "_" + fn))
            p.start()
            self.addCleanup(p.stop)
        for p in (mock.patch.object(ftguard.time, "monotonic", lambda: self.clock),
                  mock.patch.object(bpflsm, "available", lambda: (True, "bpf"))):
            p.start()
            self.addCleanup(p.stop)
        ftguard._failed.clear()
        ftguard._log.clear()
        self.addCleanup(ftguard._failed.clear)
        self.addCleanup(ftguard._log.clear)

    def _probe(self, key):
        self.reads.append(key)
        v = self.keys.get(key, "missing")
        return (None, v) if v in ("missing", "refused") else (v, None)

    def _read(self, key):
        return self._probe(key)[0]

    def _write(self, key, value):
        self.writes.append((key, value))
        why = self.stuck.get(key)
        if why is None:
            self.keys[key] = value
        return procsys.Wrote(why is None, self._read(key), why)

    @staticmethod
    def attr(prog_type):
        return struct.pack("<I", prog_type) + bytes(124)


class BeforeEachLoad(Kernel):
    def test_nothing_is_written_when_they_are_on(self):
        for jit in ("1", "2"):
            self.keys[JIT] = jit
            ftguard.loadable(self.attr(LSM))
        self.assertEqual(self.writes, [])
        self.assertEqual(self.keys[JIT], "2")

    def test_what_is_off_is_set_to_one(self):
        for kind in (LSM, TRACING):
            self.keys.update({JIT: "0", FTRACE: "0"})
            ftguard.loadable(self.attr(kind))
            self.assertEqual(self.keys, {JIT: "1", FTRACE: "1"})
        self.keys[FTRACE] = "2"      # solo 1 vale
        ftguard.loadable(self.attr(LSM))
        self.assertEqual(self.keys[FTRACE], "1")

    def test_a_tracepoint_program_only_needs_the_compiler(self):
        for kind in (RAW_TP, KPROBE):
            self.keys.update({JIT: "0", FTRACE: "0"})
            ftguard.loadable(self.attr(kind))
            self.assertEqual(self.keys, {JIT: "1", FTRACE: "0"})

    def test_what_cannot_be_set_stops_the_load(self):
        for key in (JIT, FTRACE):
            for why, code in (("refused", errno.EPERM), ("readonly", errno.EOPNOTSUPP), ("broken", errno.EOPNOTSUPP)):
                ftguard._failed.clear()
                self.keys.update({JIT: "1", FTRACE: "1", key: "0"})
                self.stuck = {key: why}
                with self.assertRaises(ftguard.SwitchOff) as got:
                    ftguard.loadable(self.attr(LSM))
                self.assertIsInstance(got.exception, bpflsm.BpfError)
                self.assertEqual((got.exception.key, got.exception.now, got.exception.why), (key, "0", why))
                self.assertEqual(got.exception.errno, code)
                self.assertIn(f"{key.replace('/', '.')}=0 ({why})", got.exception.strerror)

    def test_a_key_the_kernel_does_not_have_is_not_needed(self):
        self.keys = {}
        ftguard.loadable(self.attr(LSM))
        self.assertEqual(self.writes, [])

    def test_a_key_that_cannot_be_read_is_not_taken_for_on(self):
        self.keys[FTRACE] = "refused"
        self.stuck = {FTRACE: "refused"}
        with self.assertRaises(ftguard.SwitchOff):
            ftguard.loadable(self.attr(LSM))

    def test_a_failure_is_not_written_again_at_once(self):
        self.keys[JIT], self.stuck = "0", {JIT: "readonly"}
        for _ in range(5):
            with self.assertRaises(ftguard.SwitchOff) as got:
                ftguard.loadable(self.attr(LSM))
            self.assertEqual(got.exception.why, "readonly")
        self.assertEqual(len(self.writes), 1)
        self.clock += ftguard.FAILED_S
        self.stuck = {}
        ftguard.loadable(self.attr(LSM))
        self.assertEqual((len(self.writes), self.keys[JIT]), (2, "1"))

    def test_a_failure_is_forgotten_when_it_is_on_again(self):
        self.keys[JIT], self.stuck = "0", {JIT: "readonly"}
        with self.assertRaises(ftguard.SwitchOff):
            ftguard.loadable(self.attr(LSM))
        self.keys[JIT] = "1"
        ftguard.loadable(self.attr(LSM))
        self.keys[JIT], self.stuck = "0", {}
        ftguard.loadable(self.attr(LSM))
        self.assertEqual(self.keys[JIT], "1")


class EveryLoadGoesThroughIt(Kernel):
    def setUp(self):
        super().setUp()
        self.calls = []

        def syscall(_nr, cmd, _buf, _size):
            self.calls.append(cmd.value)
            return 7
        for p in (mock.patch.object(bpflsm, "_libc", types.SimpleNamespace(syscall=syscall)),
                  mock.patch.object(bpflsm.platform, "machine", lambda: "x86_64"),
                  mock.patch.object(ownprogs, "identity", side_effect=OSError(errno.EBADF, ""))):     # no hay programa
            p.start()
            self.addCleanup(p.stop)

    def test_the_kernel_is_not_asked_without_them(self):
        self.keys[JIT], self.stuck = "0", {JIT: "refused"}
        for load in (lambda: bpflsm.prog_load(bytes(16), 5), lambda: kshield._raw_load(bytes(16), b"x")):
            with self.assertRaises(bpflsm.BpfError) as got:
                load()
            self.assertIn("net.core.bpf_jit_enable=0", str(got.exception))
        self.assertEqual(self.calls, [])
        self.keys[JIT] = "1"
        self.assertEqual(bpflsm.prog_load(bytes(16), 5)[0], 7)
        self.assertEqual(kshield._raw_load(bytes(16), b"x"), 7)
        self.assertEqual(self.calls, [5, 5])

    def test_the_verifiers_record_is_only_asked_for_when_it_says_no(self):
        asked, answers = [], []

        def sys_(cmd, attr):
            level, size, at = struct.unpack_from("<IIQ", attr, 24)
            asked.append((level, size))
            if at:
                ctypes.memmove(at, b"R1 invalid mem access\0", 22)
            if (e := answers.pop(0)) is not None:
                raise bpflsm.BpfError(e, "no")
            return 9
        with mock.patch.object(bpflsm, "_sys", sys_):
            answers[:] = [None]
            self.assertEqual(bpflsm.prog_load(bytes(16), 5), (9, ""))
            self.assertEqual(asked, [(0, 0)])
            answers[:] = [errno.EACCES, errno.ENOSPC]               # el registro no cupo: el error es el del programa
            with self.assertRaises(bpflsm.BpfError) as got:
                bpflsm.prog_load(bytes(16), 5)
            self.assertEqual((got.exception.errno, asked[1:]), (errno.EACCES, [(0, 0), (1, bpflsm.LOG_SIZE)]))
            self.assertIn("R1 invalid mem access", str(got.exception))
            answers[:] = [errno.EAGAIN, None]
            self.assertEqual(bpflsm.prog_load(bytes(16), 5)[0], 9)

    def test_the_functions_one_only_for_what_uses_it(self):
        self.keys[FTRACE], self.stuck = "0", {FTRACE: "refused"}
        with self.assertRaises(bpflsm.BpfError):
            bpflsm.prog_load(bytes(16), 5)
        with self.assertRaises(bpflsm.BpfError):
            bpflsm.prog_load(bytes(16), 5, prog_type=TRACING, attach_type=24)
        self.assertEqual(kshield._raw_load(bytes(16), b"x"), 7)

    def test_the_other_commands_do_not_look(self):
        self.reads.clear()
        bpflsm.map_create(4, 4, 1, b"x")
        bpflsm.attach(3)
        self.assertEqual(self.reads, [])
        self.assertEqual(self.calls, [0, 17])


class NobodyLoadsElsewhere(unittest.TestCase):
    """Quién usa bpf(2) en src/arx: solo bpflsm._sys puede cargar un programa."""
    # función → qué hace con el número de bpf(2) (ninguna, salvo _sys, da BPF_PROG_LOAD)
    KNOWN = {("bpflsm.py", "_sys"), ("bpflsm.py", "next_id"), ("bpflsm.py", "available"), ("rootcheck.py", "_bpf"),
             ("selfprotect.py", "probe_outsider"), ("selfprotect.py", "probe"), ("uprobes.py", "_bpf"),
             ("hookmode.py", "_look")}         # solo si esta máquina tiene bpf(2)

    @classmethod
    def setUpClass(cls):
        cls.trees = []
        for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
            with open(path, encoding="utf-8", newline="\n") as f:
                text = f.read()
            if any(w in text for w in ("SYS_BPF", "_sys(", "_bpf(", "next_id(")):
                cls.trees.append((os.path.basename(path), ast.parse(text)))

    def test_the_users_of_the_number(self):
        got = set()
        for name, tree in self.trees:
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if any(getattr(n, "attr", getattr(n, "id", None)) == "SYS_BPF" for n in ast.walk(fn)):
                        got.add((name, fn.name))
        self.assertEqual(got, self.KNOWN)

    def test_the_command_that_loads(self):
        """BPF_PROG_LOAD (5) solo en _prog_try, por bpflsm._sys. A ese solo lo llama _prog_load, y a ese, prog_load, que
        lleva la cuenta de lo sellado (y _raw_load, por prog_load)."""
        users = set()
        for name, tree in self.trees:
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for c in ast.walk(fn):
                    if isinstance(c, ast.Call) and c.args and \
                            getattr(c.func, "attr", getattr(c.func, "id", "")) in ("_sys", "_bpf", "next_id"):
                        a = c.args[0]
                        what = a.value if isinstance(a, ast.Constant) else getattr(a, "attr", getattr(a, "id", None))
                        if what in (5, "BPF_PROG_LOAD"):
                            users.add((name, fn.name, getattr(c.func, "attr", getattr(c.func, "id", ""))))
        self.assertEqual(users, {("bpflsm.py", "_prog_try", "_sys")})
        callers = set()
        for name, tree in self.trees:
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for c in ast.walk(fn):
                        f = c.func if isinstance(c, ast.Call) else None
                        if (isinstance(f, ast.Name) and f.id == "_prog_load") or \
                                (isinstance(f, ast.Attribute) and f.attr == "_prog_load" and
                                 not (isinstance(f.value, ast.Name) and f.value.id == "self")):
                            callers.add((name, fn.name))          # el de bpflsm (kshield tiene un método suyo)
        self.assertEqual(callers, {("bpflsm.py", "prog_load"), ("hookmode.py", "_probe")})     # la prueba del modo decide 0
        last = {(name, fn.name) for name, tree in self.trees for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
                for c in ast.walk(fn) if isinstance(c, ast.Call) and
                getattr(c.func, "attr", getattr(c.func, "id", "")) == "_prog_try"}
        self.assertEqual(last, {("bpflsm.py", "_prog_load")})


class TheGuard(Kernel):
    def setUp(self):
        super().setUp()
        self.g = ftguard.Guard()

    def test_the_compiler_first(self):
        self.keys.update({JIT: "0", FTRACE: "0"})
        self.assertTrue(self.g.start())
        self.assertEqual(self.writes, [(JIT, "1"), (FTRACE, "1")])
        self.assertEqual(self.g.status(), {"net.core.bpf_jit_enable": {"value": "1", "ok": True, "why": None},
                                           "kernel.ftrace_enabled": {"value": "1", "ok": True, "why": None}})

    def test_nothing_is_touched_where_arx_has_no_programs(self):
        self.keys.update({JIT: "0", FTRACE: "0"})
        self.assertTrue(self.g.start(False))
        with mock.patch.object(bpflsm, "available", lambda: (False, "x")):
            self.assertTrue(self.g.start())
            self.assertEqual(self.g.round(), [])
        self.assertEqual((self.writes, self.g.status()), ([], None))

    def test_it_follows_the_configuration(self):
        self.g.start(False)
        self.keys[FTRACE] = "0"
        self.assertEqual(self.g.round(False), [])
        self.assertEqual([e["key"] for e in self.g.round(True)], [FTRACE])
        self.assertIsNotNone(self.g.status())
        self.keys[FTRACE] = "0"
        self.assertEqual(self.g.round(False), [])
        self.assertEqual((self.keys[FTRACE], self.g.status()), ("0", None))

    def test_a_round_sets_them_again_and_tells_it(self):
        self.g.start()
        self.assertEqual(self.g.round(), [])
        self.keys[FTRACE] = "0"
        got = self.g.round()
        self.assertEqual(self.keys[FTRACE], "1")
        self.assertEqual([(e["key"], e["was"], e["now"], e["ok"], e["n"], e["phase"]) for e in got],
                         [(FTRACE, "0", "1", True, 1, "round")])

    def test_what_is_set_again_and_again_is_told_once_a_minute_with_how_many(self):
        self.g.start()
        out = []
        for _ in range(40):
            self.keys[FTRACE] = "0"
            out += self.g.round()
            self.clock += 2
        self.assertEqual([e["n"] for e in out], [1, 30])
        self.clock += ftguard.AGAIN_S
        self.assertEqual([e["n"] for e in self.g.round()], [9])       # lo que quedaba por contar
        self.assertEqual(self.g.round(), [])

    def test_what_cannot_be_set_is_told_once_then_every_hour(self):
        self.keys[FTRACE], self.stuck = "0", {FTRACE: "readonly"}
        self.assertFalse(self.g.start())
        self.assertIn("kernel.ftrace_enabled=0 (readonly)", self.g.why())
        out = []
        for _ in range(int(ftguard.STILL_S / 2) + 5):
            out += self.g.round()
            self.clock += 2
        self.assertEqual([(e["ok"], e["why"]) for e in out], [(False, "readonly")] * 2)
        self.stuck = {FTRACE: "refused"}                             # otro motivo se dice en el acto
        self.assertEqual([e["why"] for e in self.g.round()], ["refused"])
        self.assertFalse(self.g.ok())
        self.stuck = {}
        self.clock += 2
        self.assertEqual([e["ok"] for e in self.g.round()], [True])
        self.assertTrue(self.g.ok())
        self.assertIsNone(self.g.why())

    def test_what_a_load_set_is_told_too(self):
        self.g.start()
        self.keys[JIT] = "0"
        ftguard.loadable(self.attr(LSM))
        self.assertEqual([(e["key"], e["phase"]) for e in self.g.round()], [(JIT, "load")])


class ItIsTold(unittest.TestCase):
    BAD = {"switches": {"kernel.ftrace_enabled": {"value": "0", "ok": False, "why": "readonly"},
                        "net.core.bpf_jit_enable": {"value": "1", "ok": True, "why": None}}}
    GOOD = {"switches": {"kernel.ftrace_enabled": {"value": "1", "ok": True, "why": None}}}

    def event(self, **kw):
        return {"action": "kernel_switch", "key": FTRACE, "was": "0", "now": "1", "ok": True, "why": None, "n": 3, **kw}

    def test_findings(self):
        with mock.patch.object(gate, "read_events", lambda: []):
            back, off = gate.findings([self.event()]) + gate.findings([self.event(ok=False, now="0", why="readonly")])
        self.assertEqual((back["kind"], back["sev"], back["item"]), ("kernel_switch", "high", "kernel.ftrace_enabled"))
        self.assertIn("3", back["detail"])
        self.assertEqual((off["kind"], off["sev"]), ("kernel_switch", "crit"))
        self.assertIn("sudo sysctl -w kernel.ftrace_enabled=1", off["why"])
        self.assertIn("solo lectura", off["detail"])
        self.assertNotEqual(back["fp_key"], off["fp_key"])
        broken = ftguard.findings([self.event(ok=False, now="0", why="broken")])[0]
        self.assertIn("reinicia el servidor", broken["why"])
        self.assertEqual(ftguard.findings([self.event(key="kernel/otra")]), [])

    def test_where_the_value_comes_from(self):
        from arx.modules import sysctls
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        conf, line = os.path.join(d, "90-x.conf"), os.path.join(d, "cmdline")

        def why(files="", cmdline="ro quiet\n", **e):
            for path, text in ((conf, files), (line, cmdline)):
                with open(path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
            return ftguard.findings([self.event(**e)])[0]["why"]

        with mock.patch.object(sysctls, "CONF_DIRS", (d,)), mock.patch.object(sysctls, "CONF_LAST", d + "/no"), \
                mock.patch.object(sysctls, "CMDLINE", line):
            said = conf + " lo pone en 0 al arrancar el servidor"
            self.assertIn(said, why("kernel.ftrace_enabled = 0\n", phase="start"))
            self.assertIn(said, why("kernel/ftrace_enabled=0\n", phase="round"))
            self.assertIn(said, why("kernel.ftrace_enabled=0\n", ok=False, why="readonly"))
            self.assertIn("la línea del núcleo lo pone en 0", why(cmdline="ro sysctl.kernel.ftrace_enabled=1 sysctl.kernel/ftrace_enabled=0\n"))
            # lo que lo deja puesto no es el origen, y un fichero cuenta después de la línea del núcleo
            for files, cmdline in (("kernel.ftrace_enabled=1\n", "sysctl.kernel.ftrace_enabled=0\n"),
                                   ("", "sysctl.kernel.ftrace_enabled=0 sysctl.kernel.ftrace_enabled=1\n"),
                                   ("net.core.bpf_jit_enable=0\n", "sysctl.net.core.bpf_jit_enable=0\n")):
                self.assertIn("ya estaba así cuando arrancó el gate", why(files, cmdline, phase="start"))
                self.assertIn("mira quién lo cambia (sudo journalctl)", why(files, cmdline, phase="round"))
                self.assertNotIn("al arrancar", why(files, cmdline, ok=False, why="readonly"))
            self.assertIn("la línea del núcleo lo pone en 0", why(key=JIT, cmdline="sysctl.net.core.bpf_jit_enable=0\n"))
            self.assertIn("mira quién", why("net.core.bpf_jit_enable=2\n", key=JIT, phase="load"))
            with open(line, "w", encoding="utf-8", newline="\n") as f:
                f.write("sysctl.kernel.sysrq=0 sysctl.kernel.ftrace_enabled=0\n")
            self.assertIsNone(ftguard.set_at_boot("kernel/sysrq"))                         # no es de las que Arx mantiene
            self.assertIsNotNone(ftguard.set_at_boot(FTRACE))
            os.unlink(line)
            self.assertIsNone(ftguard.set_at_boot(FTRACE))

    def test_the_tables(self):
        self.assertIn("kernel_switch", guard.LEARNING_KINDS)
        self.assertIn("kernel_switch", logchain.COMPACT_KEEP_KINDS)
        self.assertIn("kernel_switch", attack.BY_KIND)
        self.assertIn(b'"action": "kernel_switch"', gate.WAKE_ACTIONS)

    def doctor(self, st):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st):
            return doctor.check_kernel_switches({})

    def test_doctor(self):
        self.assertIn("switches", [i for i, _ in doctor.CHECKS])
        got = self.doctor(self.BAD)
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("kernel.ftrace_enabled está en 0", got["detail"])
        self.assertEqual(got["fix"], "sudo sysctl -w kernel.ftrace_enabled=1")
        for st in (self.GOOD, {"switches": None, "ok": True}, None):
            self.assertEqual(self.doctor(st)["status"], doctor.OK)

    def test_protect_status(self):
        def out(st):
            buf = io.StringIO()
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st), contextlib.redirect_stdout(buf):
                selfprotect.run(types.SimpleNamespace(protect_cmd="status"))
            return buf.getvalue()
        self.assertIn("kernel.ftrace_enabled está en 0", out(self.BAD))
        self.assertIn("sudo sysctl -w kernel.ftrace_enabled=1", out(self.BAD))
        self.assertNotIn("ftrace_enabled", out(self.GOOD))


class TheGuardianReadsThemAll(unittest.TestCase):
    def test_in_one_go(self):
        from arx.modules import gatebreak
        events = [{"action": "x"}]
        with mock.patch.object(gate, "read_events", lambda: events), mock.patch.object(gate, "findings", lambda evs: [("gate", evs)]), \
                mock.patch.object(gatebreak, "answer") as answer, mock.patch.object(gate, "health_findings", lambda: ["health"]), \
                mock.patch.object(ftguard, "local_findings", lambda: ["switches"]):
            self.assertEqual(guard._gate_findings(), [("gate", events), "health", "switches"])
        answer.assert_called_once_with(events)


class TheGateStarts(Kernel):
    """El orden al arrancar: los interruptores antes de los grupos de fanotify; y sin ellos el gate sigue."""

    def run_service(self, open_error=OSError(errno.ENOSYS, "x")):
        order = []
        real = ftguard.Guard.start

        def start(g, wanted=True):
            order.append("switches")
            return real(g, wanted)

        def opened(_g):
            order.append("fanotify")
            raise open_error
        seen = {}
        with tempfile.TemporaryDirectory(prefix="arx-ftguard-") as d, contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": d, "ARX_STATE_DIR": d}), \
                mock.patch.object(gate.sys, "platform", "linux"), mock.patch.object(gate, "_libc", lambda: None), \
                mock.patch.object(selfprotect, "other_gate", lambda: None), \
                mock.patch.object(selfprotect, "gate_places", lambda: None), \
                mock.patch.object(selfprotect, "wait_places", lambda: True), \
                mock.patch.object(gate.config, "enforce_rest", lambda: None), \
                mock.patch.object(gate.config, "config_after_places", lambda load, fallback: fallback), \
                mock.patch.object(gate, "effective_mode", lambda cfg=None: "observe"), \
                mock.patch.object(gate.sys, "setswitchinterval", lambda v: None), \
                mock.patch.object(gate, "_barriers", lambda: order.append("barriers")), \
                mock.patch.object(gate, "_update_state", lambda fn, wait=0: True), \
                mock.patch.object(gate, "_sd_notify", lambda m: None), \
                mock.patch.object(gate, "keeps_verifier", lambda: True), \
                mock.patch.object(gate, "_verifier_only", lambda cfg, fg=None, opens="off": seen.update(fg=fg) or 0), \
                mock.patch.object(ftguard.Guard, "start", start), mock.patch.object(gate.Gate, "open", opened):
            self.assertEqual(gate.run_service({"gate": {"mode": "observe"}, "protect": {"enabled": True}}), 0)
        return order, seen["fg"], out.getvalue()

    def test_before_the_groups(self):
        self.keys.update({JIT: "0", FTRACE: "0"})
        order, fg, _out = self.run_service()
        self.assertEqual(order, ["barriers", "switches", "fanotify"])
        self.assertIsInstance(fg, ftguard.Guard)
        self.assertEqual(self.keys, {JIT: "1", FTRACE: "1"})

    def test_the_keeper_has_them_before_its_first_round(self):
        from test_0112_tmpleak import _serve
        seen = []

        class Keeper:
            extra_fds = None

            def serve(self):
                seen.append(self.fg)

            def sync(self, *_a):
                seen.append(self.fg)

            start_follow = close = lambda self, *a, **k: None
            poll = lambda self: []
            accept_ok = lambda self: False
            config_in_force = lambda self, current: current

            def __init__(self, *a, **k):
                pass

        def once(g):
            g.stop.set()
            raise KeyboardInterrupt
        _serve(once, patches=(mock.patch.object(selfprotect, "Keeper", Keeper),
                              mock.patch.object(gate, "_save_status", lambda g: None)))
        self.assertGreaterEqual(len(seen), 2)
        self.assertIsInstance(seen[0], ftguard.Guard)
        self.assertEqual(len(set(map(id, seen))), 1)

    def test_without_them_it_goes_on(self):
        self.keys[FTRACE], self.stuck = "0", {FTRACE: "readonly"}
        order, fg, out = self.run_service()
        self.assertEqual(order[-1], "fanotify")
        self.assertFalse(fg.ok())
        self.assertIn("kernel.ftrace_enabled=0 (readonly)", out)


class TheKeeper(Kernel):
    """La vuelta del gate: primero los interruptores; sin ellos la autoprotección no se intenta cargar y dice por qué."""

    def keeper(self):
        k = object.__new__(selfprotect.Keeper)
        k.cfg, k.fg, k.events, k.lock = {"protect": {"enabled": True}}, ftguard.Guard(), [], selfprotect.threading.Lock()
        k.fg.start()
        return k

    def test_the_round_comes_first(self):
        k = self.keeper()
        self.keys[FTRACE] = "0"

        class Stop(Exception):
            pass

        def after(*_a, **_k):
            raise Stop
        with mock.patch.object(selfprotect.Keeper, "_arx_fds", lambda s: []), \
                mock.patch.object(selfprotect.Keeper, "_remember_dns_watch", lambda s: None), \
                mock.patch.object(selfprotect.Keeper, "_slice_writer_mode", after), \
                mock.patch.object(selfprotect, "arx_procs", after), self.assertRaises(Stop):
            k.sync()
        self.assertEqual([(e["action"], e["key"], e["ok"]) for e in k.events], [("kernel_switch", FTRACE, True)])
        self.assertEqual(self.keys[FTRACE], "1")

    def sync(self, k):
        """Una vuelta entera con dobles de todo menos de los interruptores y de la decisión de cargar."""
        k.sg = k.kc = k.lin = k.mg = k.bt = None
        k.unlocked_until, k.state_lock, k.why, k.why_code, k.extra_fds = 0.0, contextlib.nullcontext(), None, None, None
        loads = []

        class SelfGuard:
            def __init__(self, ring=None):
                loads.append(1)
                raise OSError(errno.EINVAL, "x")
        names = ("_remember_dns_watch", "_identity_events", "_sweep_foreign", "_audit_units", "_sync_modules",
                 "_sync_binds", "_sync_lineage", "watch_files", "watch_auth_file", "_sync_totp", "_recheck_auth",
                 "_sync_kcover", "_lineage_tick", "_sync_dns")
        with contextlib.ExitStack() as st:
            for n in names:
                st.enter_context(mock.patch.object(selfprotect.Keeper, n, lambda s, *a, **kw: None))
            for p in (mock.patch.object(selfprotect.Keeper, "_session_maps", lambda s: None),
                      mock.patch.object(selfprotect.Keeper, "_slice_writer_mode", lambda s: "off"),
                      mock.patch.object(selfprotect.Keeper, "creating", lambda s: contextlib.nullcontext()),
                      mock.patch.object(selfprotect, "arx_procs", lambda: {}),
                      mock.patch.object(bpflsm, "SelfGuard", SelfGuard),
                      contextlib.redirect_stdout(io.StringIO())):
                st.enter_context(p)
            k.sync()
        return loads

    def test_without_them_nothing_is_loaded_and_it_says_why(self):
        k = self.keeper()
        self.keys[FTRACE], self.stuck = "0", {FTRACE: "refused"}
        for _ in range(3):
            self.assertEqual(self.sync(k), [])
            self.clock += 2
        self.assertEqual(k.why_code, "switch")
        self.assertIn("kernel.ftrace_enabled=0 (refused)", k.why)
        self.assertEqual([(e["ok"], e["why"]) for e in k.events], [(False, "refused")])
        self.stuck = {}
        self.assertEqual(self.sync(k), [1])        # puestos otra vez, la carga se intenta en esa misma vuelta
        self.assertEqual(k.why_code, "error")

    def test_turning_it_on_later_counts(self):
        """Arrancó con la protección apagada; al ponerla, los interruptores se miran antes de la primera carga."""
        k = self.keeper()
        k.fg.start(False)
        self.keys[JIT] = "0"
        self.assertEqual(self.sync(k), [1])
        self.assertEqual(self.keys[JIT], "1")

    def test_the_gate_with_only_the_accounts(self):
        made = {}

        class Keeper:
            def __init__(self, cfg, watch_path=None):
                made["k"] = self

            def serve(self):
                made["fg"] = self.fg
                raise KeyboardInterrupt
        self.keys[JIT] = "0"
        with mock.patch.object(gate, "_barriers", lambda: None), mock.patch.object(selfprotect, "Keeper", Keeper), \
                mock.patch.object(selfprotect, "start_unit_cache", lambda: None), \
                mock.patch.object(selfprotect, "lock_memory", lambda: None):
            for given in (None, ftguard.Guard()):
                with self.assertRaises(KeyboardInterrupt):
                    gate._verifier_only({"protect": {"enabled": True}}, given)
                self.assertIsInstance(made["fg"], ftguard.Guard)
                if given is not None:
                    self.assertIs(made["fg"], given)
        self.assertEqual(self.keys[JIT], "1")


if __name__ == "__main__":
    unittest.main()

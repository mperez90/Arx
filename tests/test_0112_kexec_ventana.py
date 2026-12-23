"""0.1.2 · kexec con la ventana de una cuenta para todos, y quién pide cada módulo (modguard).

Los programas de verdad del guardián de módulos, corridos aquí por un intérprete pequeño: qué deciden con cada clase de
proceso, y lo que dejan apuntado.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm as b, intrusion, kdoors, modguard as m, selfprotect  # noqa: E402
from test_0112_cuentas_gate import _Gate  # noqa: E402

M64 = (1 << 64) - 1
UNSET = 0xFFFFFFFF                       # loginuid de lo que no nació de un inicio de sesión
USER_CG, UNIT_CG = 1000, 2000            # el cgroup de primer nivel: user.slice, y otro
STATE, LOG, REQS, SEQ = 3, 4, 5, 6
REGS = {"nr": 0x40, "nr_size": 8, "load_nr": 246, "load_flags": 0x50, "load_segs": 0x60, "file_nr": 320,
        "file_flags": 0x58}
OFF = {"arg": {"read": 1, "load": 0, "request": 0}, "loginuid": 0x700, "kexec": REGS}
NOW = 100 * 10 ** 9


class Run:
    """Un núcleo de mentira: la memoria por bytes, los mapas y las funciones auxiliares que usan estos programas."""
    CTX, TASK, PTREGS, NAME = 0x1000, 0x2000, 0x3000, 0x4000

    def __init__(self, loginuid=UNSET, cg=UNIT_CG, nr=320, flags=0, uid=0, state=(0, 0, 0, 0, 0), now=NOW,
                 comm=b"kexec", segs=4):
        self.mem, self.heap, self.now, self.cg, self.uid, self.comm = {}, 0x900000, now, cg, uid, comm
        self.tables = {STATE: {b"\0" * 4: struct.pack("<QQQQQ", *state)}, SEQ: {b"\0" * 4: b"\0" * 8}}
        self.sizes = {STATE: (4, m.STATE_VALUE), LOG: (4, m.LOG_VALUE), REQS: (m.REQ_KEY, m.REQ_VALUE), SEQ: (4, 8)}
        self.where = {}
        self.put(self.TASK + 0x700, 4, loginuid)
        self.put(self.PTREGS + REGS["nr"], 8, nr)
        self.put(self.PTREGS + REGS["load_segs"], 8, segs)
        for name in ("load_flags", "file_flags"):      # los de una llamada que no es ninguna de las dos, en los dos sitios
            if nr not in (246, 320) or (nr == 246) == (name == "load_flags"):
                self.put(self.PTREGS + REGS[name], 8, flags)

    def put(self, at, size, value):
        for i, x in enumerate((value & ((1 << 8 * size) - 1)).to_bytes(size, "little")):
            self.mem[at + i] = x

    def get(self, at, size):
        return int.from_bytes(self.raw(at, size), "little")

    def raw(self, at, size):
        return bytes(self.mem.get(at + i, 0) for i in range(size))

    def ask(self, what, arg=1):
        self.put(self.CTX + 8 * arg, 8, what)
        return self

    def alias(self, text):
        for i, x in enumerate(text.encode() + b"\0"):
            self.mem[self.NAME + i] = x
        return self.ask(self.NAME, 0)

    def helper(self, n, r):
        if n == b.HELPER_MAP_LOOKUP:
            fd, key = r[1][1], self.raw(r[2], self.sizes[r[1][1]][0])
            val = self.tables.get(fd, {}).get(key)
            if val is None:
                return 0
            at, self.heap = self.heap, self.heap + 4096
            for i, x in enumerate(val):
                self.mem[at + i] = x
            self.where[at] = (fd, key)
            return at
        if n == b.HELPER_MAP_UPDATE:
            k, v = self.sizes[r[1][1]]
            self.tables.setdefault(r[1][1], {})[self.raw(r[2], k)] = self.raw(r[3], v)
            return 0
        if n == m.HELPER_PROBE_READ_KERNEL_STR:
            for i in range(r[2]):
                self.mem[r[1] + i] = self.mem.get(r[3] + i, 0)
                if not self.mem[r[1] + i]:
                    break
            return 1
        if n == b.HELPER_COMM:
            for i, x in enumerate(self.comm.ljust(r[2], b"\0")):
                self.mem[r[1] + i] = x
            return 0
        return {b.HELPER_KTIME: self.now, b.HELPER_PID_TGID: 77 << 32 | 77, b.HELPER_UID_GID: self.uid,
                b.HELPER_ANCESTOR_CGROUP: self.cg if r[1] == 1 else 555, m.HELPER_CURRENT_TASK_BTF: self.TASK,
                m.HELPER_TASK_PT_REGS: self.PTREGS}[n]

    def run(self, prog):
        r, pc = [0] * 11, 0
        r[1], r[10] = self.CTX, 0x7FFF0000
        ins = [struct.unpack_from("<BBhi", prog, i) for i in range(0, len(prog), 8)]
        for _ in range(5000):
            op, regs, off, imm = ins[pc]
            d, s, pc = regs & 15, regs >> 4, pc + 1
            if op in (0xBF, 0xB7):
                r[d] = r[s] if op == 0xBF else imm & M64
            elif op in (0x07, 0x0F):
                r[d] = (r[d] + (imm if op == 0x07 else r[s])) & M64
            elif op == 0x57:
                r[d] &= imm & M64
            elif op == 0x67:
                r[d] = r[d] << imm & M64
            elif op == 0x77:
                r[d] >>= imm
            elif op in (0x79, 0x61):
                r[d] = self.get(r[s] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[d] + off, 8 if op == 0x7B else 4, r[s])
            elif op in (0x7A, 0x62):
                self.put(r[d] + off, 8 if op == 0x7A else 4, imm)
            elif op == 0xDB:
                fd, key = self.where[r[d]]
                self.tables[fd][key] = struct.pack("<Q", struct.unpack("<Q", self.tables[fd][key])[0] + r[s])
            elif op == 0x18:
                r[d], pc = ("map", imm), pc + 1
            elif op in (0x05, 0x15, 0x55, 0x1D, 0x2D):
                pc += off if {0x05: lambda: True, 0x15: lambda: r[d] == imm & M64, 0x55: lambda: r[d] != imm & M64,
                              0x1D: lambda: r[d] == r[s], 0x2D: lambda: r[d] > r[s]}[op]() else 0
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                return r[0] - (1 << 64) if r[0] >> 63 else r[0]
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")


def state(enforce=1, window=0, flags=m.BPF_F_ENFORCE | m.BPF_F_KEXEC, kdump=0, user_cg=USER_CG):
    return window, enforce, user_cg, flags, kdump


def decide(what=m.READING_KEXEC_IMAGE, hook="read", off=OFF, **kw):
    """(¿negado?, decisión apuntada, clase apuntada) de una carga."""
    k = Run(**kw).ask(what, off["arg"][hook])
    rc = k.run(m.load_program(hook, off, STATE, LOG))
    got = k.tables.get(LOG) or {}
    if not got:
        return rc != 0, None, None
    _n, kind, dec = struct.unpack_from("<QQQ", next(iter(got.values())))
    return rc != 0, m.DECIDED[dec], m.KIND_NAME[kind & 0xFF]


SESSION = {"loginuid": 1000, "cg": USER_CG}


class Kexec(unittest.TestCase):
    def test_everyone_needs_the_window(self):
        """Una sesión, un servicio (o una unidad de systemd-run) y lo que está en el cgroup raíz: lo mismo para todos."""
        for who in (SESSION, {"loginuid": 1000}, {}, {"cg": 0}):
            for hook, nr in (("read", 320), ("load", 246)):
                with self.subTest(who=who, hook=hook):
                    self.assertEqual(decide(hook=hook, nr=nr, state=state(), **who), (True, "denied", "kexec"))
                    self.assertEqual(decide(hook=hook, nr=nr, state=state(window=NOW + 1), **who),
                                     (False, "window", "kexec"))

    def test_the_initramfs_of_kexec_too(self):
        self.assertEqual(decide(m.READING_KEXEC_INITRAMFS, state=state()), (True, "denied", "kexec"))

    def test_without_self_protection_a_service_is_only_recorded(self):
        flags = m.BPF_F_ENFORCE
        self.assertEqual(decide(state=state(flags=flags)), (False, "allowed", "kexec"))
        self.assertEqual(decide(state=state(flags=flags), **SESSION), (True, "denied", "kexec"))

    def test_observing_nothing_is_refused(self):
        self.assertEqual(decide(state=state(enforce=0, flags=0)), (False, "allowed", "kexec"))
        self.assertEqual(decide(state=state(enforce=0, flags=0), **SESSION), (False, "observed", "kexec"))

    def test_modules_stay_as_they_were(self):
        for what in (m.READING_MODULE, m.READING_MODULE_COMPRESSED):
            self.assertEqual(decide(what, state=state()), (False, "allowed", "module"))          # un servicio
            self.assertEqual(decide(what, state=state(), cg=0), (False, None, None))             # el propio núcleo
            self.assertEqual(decide(what, state=state(), **SESSION), (True, "denied", "module"))
        self.assertEqual(decide(1, state=state(), **SESSION), (False, None, None))               # firmware


class CrashKernel(unittest.TestCase):
    BOOT = NOW + 10 ** 9

    def test_a_service_loads_it_at_boot(self):
        for hook, nr, flag in (("read", 320, m.KEXEC_FILE_ON_CRASH), ("load", 246, m.KEXEC_ON_CRASH)):
            with self.subTest(hook=hook):
                kw = {"hook": hook, "nr": nr, "flags": flag}
                self.assertEqual(decide(state=state(kdump=self.BOOT), **kw), (False, "allowed", "kdump"))
                self.assertEqual(decide(state=state(kdump=0), **kw), (True, "denied", "kdump"))      # ya hay uno
                self.assertEqual(decide(state=state(kdump=self.BOOT), **kw, **SESSION), (True, "denied", "kdump"))
                self.assertEqual(decide(state=state(kdump=self.BOOT), **kw, cg=USER_CG), (True, "denied", "kdump"))
                self.assertEqual(decide(state=state(kdump=self.BOOT), **kw, loginuid=1000), (True, "denied", "kdump"))
                self.assertEqual(decide(state=state(window=NOW + 1), **kw, **SESSION), (False, "window", "kdump"))

    def test_only_the_crash_kernel(self):
        """Las banderas son las de la propia llamada: las de la otra, o una llamada que no es ninguna, no valen."""
        for hook, nr, flags in (("read", 320, 0), ("read", 320, m.KEXEC_ON_CRASH), ("load", 246, 0),
                                ("load", 246, m.KEXEC_FILE_ON_CRASH), ("load", 283, 3), ("load", 528, 3)):
            with self.subTest(hook=hook, nr=nr, flags=flags):
                self.assertEqual(decide(hook=hook, nr=nr, flags=flags, state=state(kdump=self.BOOT)),
                                 (True, "denied", "kexec"))

    def test_unloading_puts_no_code_in_the_kernel(self):
        """kexec_load sin segmentos: kdump se para así al apagar."""
        for who in ({}, SESSION):
            for flags in (0, m.KEXEC_ON_CRASH):
                self.assertEqual(decide(hook="load", nr=246, segs=0, flags=flags, state=state(), **who),
                                 (False, None, None))
        self.assertEqual(decide(hook="read", nr=320, segs=0, state=state())[0], True)      # la otra no tiene segmentos

    def test_a_kernel_that_does_not_say_which(self):
        off = {**OFF, "kexec": None}
        self.assertEqual(decide(off=off, state=state(kdump=self.BOOT)), (False, "allowed", "kexec"))
        self.assertEqual(decide(off=off, state=state()), (True, "denied", "kexec"))

    def test_the_boot_time_window(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        paths = (str(d / "loaded"), str(d / "size"))

        def until(now, loaded="0", size="268435456", soft=lambda: None):
            (d / "loaded").write_text(loaded + "\n")
            (d / "size").write_text(size + "\n")
            return m.kdump_until(now, paths, soft)
        self.assertEqual(until(20.0), m.KDUMP_BOOT_S * 10 ** 9)
        self.assertEqual(until(20.0, loaded="1"), 0)                       # ya hay uno: cambiarlo pide la ventana
        self.assertEqual(until(20.0, size="0"), 0)                         # sin crashkernel= no hay volcado que cargar
        self.assertEqual(until(m.KDUMP_BOOT_S + 1.0, soft=lambda: 0.0), 0)      # no hubo soft-reboot
        self.assertIsNone(until(m.KDUMP_BOOT_S + 1.0))                     # systemd no contesta
        self.assertEqual(until(5000.0, soft=lambda: 4990.0), int(4990.0 + m.KDUMP_BOOT_S) * 10 ** 9)   # soft-reboot
        self.assertEqual(until(9000.0, soft=lambda: 4990.0), 0)
        self.assertEqual(m.kdump_until(20.0, (str(d / "no"), str(d / "size"))), 0)

    def test_when_the_last_soft_reboot_began(self):
        from arx import sdbus
        for props, want in (({}, None), ({"SoftRebootsCount": 0, "ShutdownStartTimestampMonotonic": 7}, 0.0),
                            ({"SoftRebootsCount": 1}, None),
                            ({"SoftRebootsCount": 2, "ShutdownStartTimestampMonotonic": 4_990_000_000}, 4990.0)):
            with mock.patch.object(sdbus, "manager_property", props.get):
                self.assertEqual(m._soft_reboot_start(), want)


class Regs(unittest.TestCase):
    class Btf:
        KIND_FUNC = 12
        fields = {"orig_ax": 120, "r10": 56, "r8": 72, "si": 104, "regs": 0, "syscallno": 280}

        def __init__(self, helper=True):
            self.helper = helper

        def find(self, _kind, _name):
            return 9 if self.helper else None

        def member(self, _struct, field):
            return self.fields.get(field)

    def test_each_architecture(self):
        self.assertEqual(m.kexec_regs(self.Btf(), "x86_64"),
                         {"nr": 120, "nr_size": 8, "load_nr": 246, "load_flags": 56, "load_segs": 104, "file_nr": 320,
                          "file_flags": 72})
        self.assertEqual(m.kexec_regs(self.Btf(), "aarch64"),
                         {"nr": 280, "nr_size": 4, "load_nr": 104, "load_flags": 24, "load_segs": 8, "file_nr": 294,
                          "file_flags": 32})
        self.assertIsNone(m.kexec_regs(self.Btf(), "riscv64"))
        self.assertIsNone(m.kexec_regs(self.Btf(helper=False), "x86_64"))


class Keeper(unittest.TestCase):
    """El gate: cuándo pide kexec la ventana a todos."""

    def sync(self, enabled, sg=None, guard="enforce", until=0.0):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.cfg = {"protect": {"enabled": enabled}, "modules": {"guard": guard}}
        k.sg, k.mod_unlocked_until, k.mg_why, k.events, k.extra_fds = sg, until, None, [], None
        k.lock = mock.MagicMock()
        k.mg = mock.Mock(own_fds=lambda: [], prog_ids=set())
        k._arx_fds = lambda: []
        with mock.patch.object(selfprotect, "arx_procs", lambda: {}), \
                mock.patch.object(selfprotect, "_publish_ids", lambda ids: None), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": cfg["protect"]["enabled"]}), \
                mock.patch.object(m, "user_slice_id", lambda: USER_CG), \
                mock.patch.object(m, "kdump_until", lambda now: 0):
            k._sync_modules()
        return k, k.mg.set.call_args

    def test_with_self_protection_on(self):
        self.assertTrue(self.sync(True)[1].kwargs["kexec"])
        self.assertFalse(self.sync(False)[1].kwargs["kexec"])

    def test_editing_the_configuration_does_not_loosen_it(self):
        """Los programas de la autoprotección siguen puestos hasta que una cuenta la apaga: kexec, igual."""
        self.assertTrue(self.sync(False, sg=object())[1].kwargs["kexec"])

    def test_the_crash_kernel_is_looked_at_until_it_is_there(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        with mock.patch.object(m, "kdump_until", side_effect=[900, 900, 0]) as ku:
            self.assertEqual([k._kdump_until() for _ in range(6)], [900, 900, 0, 0, 0, 0])
        self.assertEqual(ku.call_count, 3)
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        with mock.patch.object(m, "kdump_until", return_value=None) as ku:          # systemd no contesta
            self.assertEqual([k._kdump_until() for _ in range(9)], [0] * 9)
        self.assertEqual(ku.call_count, 5)

    def test_the_state_the_kernel_reads(self):
        g = m.ModGuard.__new__(m.ModGuard)
        g.state_fd = STATE
        with mock.patch.object(b, "map_update") as up:
            g.set(True, USER_CG, 5, now=1.0, kexec=True, kdump_until_ns=9)
            g.set(False, USER_CG, 0, now=2.0, kexec=True)                  # observando no se niega nada
        self.assertEqual([struct.unpack("<QQQQQ", c.args[2]) for c in up.call_args_list],
                         [(5, 1, USER_CG, m.BPF_F_ENFORCE | m.BPF_F_KEXEC, 9), (0, 0, USER_CG, 0, 0)])


class Status(_Gate):
    """Lo que contesta el gate y enseña `arx protect modules`."""

    def shown(self, kexec=True, requests=True, why=None):
        self.start()
        g = m.ModGuard.__new__(m.ModGuard)
        g.state_fd, g.bpf_hook, g.requests_on, g.requests_why = STATE, True, requests, why
        with mock.patch.object(b, "map_update"):
            g.set(True, USER_CG, 0, kexec=kexec)
        self.k.mg = g
        self.addCleanup(setattr, self.k, "mg", None)
        out = io.StringIO()
        with mock.patch.object(selfprotect, "ask_gate", self.ask), contextlib.redirect_stdout(out):
            self.assertEqual(selfprotect.modules_cmd({}, mock.Mock(action="status", value=None)), 0)
        return out.getvalue()

    def test_who_needs_the_window_for_kexec(self):
        self.assertIn("con una ventana abierta para todos", self.shown())
        self.assertIn("con una ventana abierta desde una sesión", self.shown(kexec=False))

    def test_whether_the_requests_are_recorded(self):
        self.assertIn("quién hace que el núcleo cargue cada módulo", self.shown())
        self.assertIn("sin apuntar: BpfError: no", self.shown(requests=False, why="BpfError: no"))


class Told(unittest.TestCase):
    def ev(self, **kw):
        return {"action": "kernel_code", "pid": 42, "uid": 0, "comm": "kexec", "exe": "/usr/sbin/kexec",
                "decision": "denied", "kind": "kexec", **kw}

    def test_who_from_where_and_how_to_do_it(self):
        f = m.findings([self.ev(unit="kexec-load.service", user="root")])[0]
        self.assertEqual((f["sev"], f["kind"]), ("crit", "kernel_code_denied"))
        self.assertIn("kexec-load.service", f["detail"])
        self.assertIn("arx protect modules unlock", f["why"])
        self.assertIn("systemctl kexec", f["why"])
        self.assertNotIn("user", f["target"])                              # un servicio de root no es una cuenta
        f = m.findings([self.ev(unit="", session_uid=1000, user="ana")])[0]
        self.assertIn("una sesión de ana", f["detail"])
        self.assertEqual(intrusion.actor_of(f)[0], "ana")

    def test_the_crash_kernel_says_how_to_reload_it(self):
        for loaded, words in (("1", "sigue el que estaba"), ("0", "no guardará el volcado")):
            with mock.patch.object(m, "_first_line", lambda path: loaded):
                f = m.findings([self.ev(kind="kdump", unit="kdump-tools.service")])[0]
            self.assertIn(words, f["detail"])
        self.assertEqual((f["sev"], f["kind"]), ("high", "kernel_code_denied"))
        self.assertIn("kdump-tools", f["why"])
        self.assertEqual(m.findings([self.ev(kind="kdump", decision="allowed", unit="kdump-tools.service")]), [])

    def test_without_self_protection_it_is_told_anyway(self):
        f = m.findings([self.ev(decision="allowed", unit="web.service", typed=True)])[0]
        self.assertEqual((f["sev"], f["kind"]), ("high", "kernel_code_load"))
        self.assertIn("web.service", f["detail"])
        self.assertEqual(m.findings([self.ev(decision="allowed", unit="kdump.service", typed=False)]), [])   # no se sabe

    def test_kdump_at_boot_is_not_news(self):
        """Su unidad (oneshot) ya no tiene cgroup cuando se lee: no es una unidad efímera de systemd-run."""
        def told(loaded="0", **kw):
            with mock.patch.object(m, "_first_line", lambda path: loaded):
                return len(m.findings([self.ev(decision="allowed", **kw)]))
        self.assertEqual(told(kind="kdump", unit="", typed=True), 0)
        self.assertEqual(told(kind="kdump", unit="run-u7.service", typed=True), 1)
        self.assertEqual(told(kind="kexec", unit="", typed=False), 0)
        self.assertEqual(told(kind="kexec", unit="", typed=False, loaded="1"), 1)      # quedó uno para reiniciar
        self.assertEqual(told(kind="kexec", unit="", typed=True), 1)
        self.assertEqual(told(kind="module", unit=""), 1)

    def test_two_units_are_two_alerts(self):
        fps = {m.findings([self.ev(unit=u)])[0]["fp_key"] for u in ("a.service", "b.service")}
        self.assertEqual(len(fps), 2)


class Requests(unittest.TestCase):
    """kernel_module_request: solo apunta."""

    def ask(self, alias, **kw):
        k = Run(comm=b"python3", **kw).alias(alias)
        self.assertEqual(k.run(m.request_program(OFF, REQS, SEQ)), 0)
        return k

    def test_who_asked_for_what(self):
        k = self.ask("net-pf-21", uid=33, loginuid=UNSET)
        (key, val), = k.tables[REQS].items()
        self.assertEqual(struct.unpack_from("<I", key)[0], 77)
        self.assertEqual(key[4:], b"net-pf-21".ljust(28, b"\0"))
        self.assertEqual(struct.unpack_from("<QQQQQ", val), (1, NOW, 33, UNSET, 555))
        self.assertEqual(val[40:56], b"python3".ljust(16, b"\0"))
        self.assertEqual(val[56:].split(b"\0")[0], b"net-pf-21")
        self.assertEqual(k.tables[SEQ][b"\0" * 4], struct.pack("<Q", 1))

    def test_what_is_not_recorded(self):
        for alias, uid, there in (("binfmt-464c", 33, False), ("netdev-eth9", 0, False), ("netdev-eth9", 33, True),
                                  ("fs-udf", 0, True)):
            with self.subTest(alias=alias, uid=uid):
                self.assertEqual(REQS in self.ask(alias, uid=uid).tables, there)

    def guard(self, rows):
        g = m.ModGuard.__new__(m.ModGuard)
        g.requests_on, g.reqs_fd, g.asked, g.asked_under = True, REQS, {}, None
        items = {}
        for uid, alias in rows:
            k = Run(uid=uid, comm=b"x").alias(alias)
            k.run(m.request_program(OFF, REQS, SEQ))
            items.update(k.tables[REQS])
        for p in (mock.patch.object(b, "map_items", lambda *a, **k: dict(items)),
                  mock.patch.object(b, "map_delete", lambda *a: None),
                  mock.patch.object(m, "session_uid", lambda cg: None),
                  mock.patch.object(m, "unit_of", lambda cg: "web.service")):
            p.start()
            self.addCleanup(p.stop)
        return g

    def test_once_an_hour(self):
        g = self.guard([(33, "net-pf-21")])
        self.assertEqual([(e["alias"], e["uid"], e["unit"], e["kind"]) for e in g.requests(now=0.0)],
                         [("net-pf-21", 33, "web.service", "module_request")])
        self.assertEqual(g.requests(now=100.0), [])
        self.assertEqual(len(g.requests(now=m.REQ_AGAIN_S + 1)), 1)

    def test_asked_again_under_other_modprobe_rules(self):
        self.assertEqual(m.MODPROBE_D, os.path.dirname(kdoors.DROPIN))
        g = self.guard([(33, "algif-aead")])
        with tempfile.TemporaryDirectory() as d, mock.patch.object(m, "MODPROBE_D", d):
            os.utime(d, ns=(1, 1))
            self.assertEqual(len(g.requests(now=0.0)), 1)
            self.assertEqual(g.requests(now=10.0), [])                  # la misma respuesta: una vez por hora
            os.utime(d, ns=(2, 2))                                      # se puso o se quitó una regla
            self.assertEqual([e["alias"] for e in g.requests(now=20.0)], ["algif-aead"])
            self.assertEqual(g.requests(now=30.0), [])

    def test_many_at_once_do_not_hide_a_protocol(self):
        g = self.guard([(33, f"crypto-{i:03}") for i in range(m.REQ_BATCH + 20)] + [(33, "net-pf-21")])
        got = g.requests(now=0.0)
        self.assertEqual(got[0]["alias"], "net-pf-21")
        self.assertEqual(len(got), m.REQ_BATCH + 1)
        self.assertEqual((got[-1]["alias"], got[-1]["n"]), (None, 21))


if __name__ == "__main__":
    unittest.main()

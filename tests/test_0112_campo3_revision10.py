"""0.1.2 · rev-deteccion10, sobre la sonda de Samba: Arx no marca por su identidad, no por su cgroup (1); el aviso del
principal nunca cae en el tope (2); un mapa nuevo empieza de cero y, con marcas perdidas sin barrer, nada cuenta (3);
todo destino de un ATTACH queda marcado (4); en x86 un int3 solo vale donde hay un uprobe registrado (5); y lo que dio
«ok» queda atado a su contenido (6).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import bpflsm, smbprobe, uprobes  # noqa: E402
from test_0112_campo3_revision7 import CLEAN_MAPS, LIBC, OFF_T, MainAdmission, _insns  # noqa: E402
from test_0112_identidad_arx import IdentVM  # noqa: E402

TARGET, ME, CTX = 0x10000, 0x20000, 0x30000
TICK = bpflsm.NSEC_PER_TICK


class HookVM(IdentVM):
    """Lo que el programa escribe por el puntero de un valor (el contador de over) se queda en el mapa."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.addr: dict = {}

    def helper(self, n, r):
        if n == bpflsm.HELPER_MAP_LOOKUP:
            name = self._name(r[1])
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(self.keysize[name]))
            val = self.tables.setdefault(name, {}).get(key)
            if val is None:
                return 0
            if (name, key) not in self.addr:
                a, self.heap = self.heap, self.heap + 64
                for i, byte in enumerate(val):
                    self.mem[a + i] = byte
                self.addr[(name, key)] = a
            return self.addr[(name, key)]
        return super().helper(n, r)

    def value(self, name, key):
        a = self.addr.get((name, key))
        if a is None:
            return self.tables.get(name, {}).get(key)
        return bytes(self.mem.get(a + i, 0) for i in range(self.valsize[name]))


def hook_vm(me_tgid=4242, me_ticks=50, mode=smbprobe.PTRACE_MODE_ATTACH, ident=(), full=False, thread=False):
    vm = HookVM(OFF_T, {"tainted": 8, "ident": 5, "over": 4}, {"tainted": 16, "ident": 16, "over": 4},
                {"tainted": smbprobe.TAINT_VAL, "ident": 4, "over": 8}, current=ME, full={"tainted"} if full else ())
    vm.task(TARGET, 777, 900 * TICK)                                       # el destino: un proceso cualquiera
    if thread:
        vm.task(ME + 0x4000, me_tgid, me_ticks * TICK)
        vm.task(ME, me_tgid, (me_ticks + 5) * TICK, leader=ME + 0x4000)
    else:
        vm.task(ME, me_tgid, me_ticks * TICK)
    vm.put(CTX, 8, TARGET)
    vm.put(CTX + 8, 8, mode)
    vm.tables["ident"] = {bpflsm.ident_key(t, s): struct.pack("<I", 1) for t, s in ident}
    vm.tables["over"] = {struct.pack("<I", 0): bytes(8), struct.pack("<I", 1): bytes(8)}
    return vm


KEY_777 = struct.pack("<IIQ", 777, 0, 900)


class HookByIdentity(unittest.TestCase):
    """1 y 4, con el programa del gancho ejecutado."""

    def prog(self, task_btf=False):
        return smbprobe.ptrace_program(OFF_T, 8, 5, 4, task_btf=task_btf)

    def test_4_any_target_of_an_attach_is_marked_with_who_and_its_start(self):
        for btf in (False, True):
            vm = hook_vm()
            self.assertEqual(vm.run(self.prog(btf), CTX), 0)                  # nunca niega
            val = vm.tables["tainted"][KEY_777]
            by, mode, by_start = struct.unpack_from("<IIQ", val)
            self.assertEqual((by, mode, by_start), (4242, smbprobe.PTRACE_MODE_ATTACH, 50))
            self.assertEqual(val[16:23], b"intruso")

    def test_4_reading_is_not_marked(self):
        vm = hook_vm(mode=0x01)                                               # PTRACE_MODE_READ
        vm.run(self.prog(), CTX)
        self.assertNotIn("tainted", vm.tables)

    def test_1_arx_by_its_identity_does_not_mark_and_a_cgroup_does_not_make_anyone_arx(self):
        for btf in (False, True):
            vm = hook_vm(ident={(4242, 50)})                                  # el gate: su tgid y su arranque
            vm.run(self.prog(btf), CTX)
            self.assertNotIn(KEY_777, vm.tables.get("tainted", {}))
            vm = hook_vm(ident={(4242, 50)}, thread=True)                     # un hilo suyo: el arranque del líder
            vm.run(self.prog(btf), CTX)
            self.assertNotIn(KEY_777, vm.tables.get("tainted", {}))
            vm = hook_vm(ident={(4242, 49)})                                  # su número, otro proceso
            vm.run(self.prog(btf), CTX)
            self.assertIn(KEY_777, vm.tables["tainted"])
        self.assertNotIn(bpflsm.HELPER_ANCESTOR_CGROUP, [i[3] for i in _insns(self.prog()) if i[0] == 0x85])

    def test_3_a_mark_that_does_not_fit_is_counted(self):
        vm = hook_vm(full=True)
        self.assertEqual(vm.run(self.prog(), CTX), 0)
        self.assertEqual(struct.unpack("<Q", vm.value("over", struct.pack("<I", 0)))[0], 1)
        vm = hook_vm()
        vm.run(self.prog(), CTX)
        self.assertEqual(vm.value("over", struct.pack("<I", 0)), bytes(8))

    def test_1_userspace_drops_only_marks_whose_accessor_is_arx_by_identity(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(tainted=9, ident_want={(4242, 50)}, by_exe={})
        m = {struct.pack("<IIQ", 100, 0, 5): struct.pack("<IIQ16s", 4242, 2, 51, b"arx-gate"),   # su número, otro
             struct.pack("<IIQ", 101, 0, 6): struct.pack("<IIQ16s", 4242, 2, 50, b"arx-gate")}   # el gate de verdad
        with mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: dict(m)), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: m.pop(k, None) is not None), \
                mock.patch.object(smbprobe, "_start", lambda pid: {100: "5", 101: "6"}.get(pid)), \
                mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            got = smbprobe.touched()
        self.assertEqual(list(got), [100])                                    # en el cgroup de Arx o no, sigue
        self.assertEqual(list(m), [struct.pack("<IIQ", 100, 0, 5)])

    def test_1_the_map_of_the_hook_holds_the_verified_identity(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(ident=5, ident_keys={(1, 1)})
        got = {}
        with mock.patch("arx.modules.selfprotect.arx_identity", lambda: {(4242, 50), (4343, 60)}), \
                mock.patch.object(bpflsm, "sync_ident", lambda fd, want, have: got.update(fd=fd, want=want,
                                                                                          have=have) or set(want)):
            smbprobe._fill_ident()
        self.assertEqual(got, {"fd": 5, "want": {(4242, 50), (4343, 60)}, "have": {(1, 1)}})
        self.assertEqual(smbprobe._live["ident_keys"], {(4242, 50), (4343, 60)})
        self.assertEqual(smbprobe._live["ident_want"], {(4242, 50), (4343, 60)})

    def test_the_hook_loads_by_btf_on_5_11_and_falls_back_if_the_kernel_refuses(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        tried = []

        def load(prog, attach, name):
            tried.append(bpflsm.HELPER_CURRENT_TASK_BTF in [i[3] for i in _insns(prog) if i[0] == 0x85])
            if tried[-1]:
                raise bpflsm.BpfError(22, "invalid")
            return 33, None
        with mock.patch.object(bpflsm, "available", lambda: (True, "")), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 7), \
                mock.patch.object(bpflsm, "prog_load", load), mock.patch.object(bpflsm, "attach", lambda fd: 34), \
                mock.patch.object(smbprobe, "_fill_ident", lambda: set()), \
                mock.patch.object(smbprobe, "_kernel", lambda: (6, 1)):
            smbprobe._live["over_seen"] = 5
            self.assertEqual(smbprobe._hook_ptrace(OFF_T, 7), 7)
        self.assertEqual(tried, [True, False])
        self.assertEqual(smbprobe._live["over_seen"], 0)                     # 3: el mapa nuevo empieza de cero


class NothingCountsWithLostMarks(unittest.TestCase):
    """3: los programas que cuentan no cuentan mientras over[0] != over[1]; el barrido apunta over[1] cuando ya sacó a
    los principales de entonces."""

    def test_the_counting_programs_compare_lost_and_seen(self):
        for arch in ("x86_64", "aarch64"):
            for prog in (smbprobe.entry_program(4, smbprobe.ARG2_OFF[arch], off=OFF_T, exes_fd=6, mains_fd=7,
                                                tainted_fd=9, over_fd=11),
                         smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5, off=OFF_T, exes_fd=6, mains_fd=7,
                                          tainted_fd=9, over_fd=11)):
                ins = _insns(prog)
                at = [k for k, i in enumerate(ins) if i[0] == 0x18 and i[3] == 11]
                self.assertEqual(len(at), 2)                                  # over[0] y over[1]
                self.assertEqual([ins[k - 1][3] for k in at], [0, smbprobe.OVER_ACK])
                tail = ins[at[1]:at[1] + 10]
                self.assertTrue(any(i[0] == 0x5D for i in tail))              # distintos: fuera

    def test_the_sweep_acknowledges_after_taking_the_mains_out(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(mains=9, main_keys={100}, trusted={100}, untrusted={}, over_seen=0, overflowed=set(),
                              over=4)
        order = []
        with mock.patch.object(smbprobe, "mains", lambda pid: {100}), \
                mock.patch.object(smbprobe, "main_trust", lambda pid: []), \
                mock.patch.object(smbprobe, "_note_trust", lambda bad, ms=None: None), \
                mock.patch.object(smbprobe, "_fill_ident", lambda: order.append("ident") or set()), \
                mock.patch.object(smbprobe, "touched", dict), \
                mock.patch.object(smbprobe, "_start", lambda pid: "5"), \
                mock.patch.object(smbprobe, "overflow", lambda: 2), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: order.append(("del", fd)) or True), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: order.append(("upd", fd, k, v))):
            smbprobe._fill_mains(100)
        self.assertEqual(order, ["ident", ("del", 9), ("upd", 4, struct.pack("<I", 1), struct.pack("<Q", 2))])
        self.assertEqual(smbprobe._live["trusted"], set())


class AlertsOfTouched(unittest.TestCase):
    """2: el tope de la hora es solo para hijos tocados sin otro motivo."""

    def setUp(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        for d in (smbprobe._touch_seen, smbprobe._touch_over):
            d.clear()
            self.addCleanup(d.clear)

    def test_2_the_main_always_has_its_own_alert_with_the_executable_and_escaped_text(self):
        kids = {7000 + i: {"by": "9", "by_start": "1", "by_exe": "/usr/bin/gdb", "comm": "gdb", "start": str(i),
                           "role": "child", "mode": "2"} for i in range(smbprobe.TOUCH_CAP + 2)}
        smbprobe._live.update(untrusted={}, untrusted_kids={}, touched=dict(kids))
        with mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            smbprobe.findings(now=1e6)
            smbprobe._live["untrusted"] = {
                100: [("touched", {"by": "31337", "by_start": "4", "by_exe": "/tmp/x", "comm": "arx-gate\nfalso",
                                   "start": "5", "role": "main", "mode": "2"}),
                      ("rewritten", {"path": LIBC, "kb": "4"})]}
            f = smbprobe.findings(now=1e6 + 60)
        mine = [x for x in f if (x.get("target") or {}).get("pid") == 100]
        self.assertEqual(len(mine), 1)
        self.assertIn("reescrito", mine[0]["detail"])
        self.assertIn("31337, /tmp/x", mine[0]["detail"])                       # el ejecutable de quien accedió
        self.assertNotIn("\n", mine[0]["detail"])                               # el nombre, escapado
        self.assertIn("arx-gate\\nfalso", mine[0]["detail"])
        many = [x for x in f if "touched-many" in x["fp_key"]]
        self.assertEqual(len(many), 1)
        self.assertIn("7010, 7011", many[0]["detail"])
        self.assertEqual(many[0]["target"]["pids"], [7010, 7011])

    def test_2_the_aggregate_counts_the_last_hour_not_only_now(self):
        kids = {7000 + i: {"by": "9", "comm": "gdb", "start": str(i), "role": "child"}
                for i in range(smbprobe.TOUCH_CAP + 3)}
        smbprobe._live.update(untrusted={}, untrusted_kids={}, touched=dict(kids))
        with mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            smbprobe.findings(now=1e6)
            smbprobe._live["touched"] = {k: v for k, v in kids.items() if k < 7000 + smbprobe.TOUCH_CAP}
            f = smbprobe.findings(now=1e6 + 600)                               # los de más ya salieron
            self.assertIn("otros 3 smbd hijos", next(x["detail"] for x in f if "touched-many" in x["fp_key"]))
            f = smbprobe.findings(now=1e6 + 3700)                              # pasada la hora
        self.assertFalse(any("touched-many" in x["fp_key"] for x in f))


class BreakpointsWhereRegistered(unittest.TestCase):
    """5: en x86 un 0xCC solo vale en el byte de un uprobe registrado; el BRK de arm64, entero y alineado."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live["own_sites"] = set()

    def fake(self, orig: bytes, new: bytes, at: int = 64):
        page = os.sysconf("SC_PAGE_SIZE")
        code = bytearray(b"\x90" * page)
        code[at:at + len(orig)] = orig
        mem = bytearray(code)
        mem[at:at + len(new)] = new
        d = os.path.join(self.tmp, "proc", "100")
        shutil.rmtree(os.path.join(self.tmp, "proc"), True)
        os.makedirs(os.path.join(d, "map_files"))
        lo = 16 * page
        with open(os.path.join(d, "pagemap"), "wb") as f:
            f.write(b"\0" * (lo // page) * 8 + struct.pack("<Q", 1 << 63))
        with open(os.path.join(d, "mem"), "wb") as f:
            f.write(b"\0" * lo + bytes(mem))
        with open(os.path.join(d, "map_files", "r"), "wb") as f:
            f.write(bytes(code))
        st = os.stat(os.path.join(d, "map_files", "r"))
        return lo, page, (st.st_dev, st.st_ino)

    def check(self, arch, lo, page, sites=()):
        with mock.patch.object(smbprobe, "PROC", os.path.join(self.tmp, "proc")), \
                mock.patch.object(smbprobe.platform, "machine", lambda: arch), \
                mock.patch.object(uprobes, "registered", lambda dev, ino, off, now=None: (dev, ino, off) in sites):
            return smbprobe.only_breakpoints(100, "r", lo, page, 0)

    def test_5_x86_a_cc_in_the_middle_of_an_instruction_is_rewritten_code(self):
        for orig, new, at in ((b"\x74\x05", b"\x74\xcc", 65),                      # je +5 → je -52
                              (b"\x8b\x45\xec", b"\x8b\x45\xcc", 66),              # [rbp-0x14] → [rbp-0x34]
                              (b"\xe8\x10\x20\x00\x00", b"\xe8\x10\x20\x00\xcc", 68)):   # call rel32, byte alto
            lo, page, key = self.fake(orig, new)
            self.assertFalse(self.check("x86_64", lo, page), orig)
            self.assertTrue(self.check("x86_64", lo, page, {(*key, at)}), orig)   # con un uprobe ahí, sí
            self.assertFalse(self.check("x86_64", lo, page, {(*key, at + 1)}), orig)

    def test_5_the_own_probe_counts_as_registered(self):
        lo, page, key = self.fake(b"\x55", b"\xcc")
        smbprobe._live["own_sites"] = {(*key, 64)}
        self.assertTrue(self.check("x86_64", lo, page))

    def test_5_arm64_brk_whole_and_aligned(self):
        brk = struct.pack("<I", 0xD42000A0)
        lo, page, _key = self.fake(b"\x1f\x20\x03\xd5", brk)
        self.assertTrue(self.check("aarch64", lo, page))


class OkByContent(unittest.TestCase):
    """6: lo que dio «ok» queda atado a su contenido: cambiarlo en el inodo borrado y reponer el mtime no vale."""
    write, codes = MainAdmission.write, MainAdmission.codes

    def setUp(self):
        MainAdmission.setUp(self)
        smbprobe._ok_inodes.clear()
        self.addCleanup(smbprobe._ok_inodes.clear)
        d = os.path.join(self.proc, "100", "map_files")
        os.makedirs(d)
        self.lib = os.path.join(d, "7f00-7f10")
        with open(self.lib, "wb") as f:
            f.write(b"A" * 4096)
        smbprobe._remember_ok(self.lib, smbprobe._sig(self.lib))
        self.write(maps=CLEAN_MAPS.replace(f"{LIBC}\n", f"{LIBC} (deleted)\n"))

    def test_6_same_content_keeps_counting_even_with_another_ctime(self):
        self.assertEqual(self.codes(), ["updated"])
        os.chmod(self.lib, 0o600)                                              # otro ctime, el mismo contenido
        self.assertEqual(self.codes(), ["updated"])
        smbprobe._ok_inodes.clear()                                            # tras reiniciar Arx: del estado
        self.assertEqual(self.codes(), ["updated"])

    def test_6_other_content_with_the_mtime_put_back_is_not_ok(self):
        st = os.stat(self.lib)
        with open(self.lib, "r+b") as f:
            f.write(b"\xcc" * 64)
        os.utime(self.lib, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.codes(), ["deleted"])

    def test_6_what_changed_while_it_was_read_is_not_remembered(self):
        other = os.path.join(self.tmp, "liby.so")
        with open(other, "wb") as f:
            f.write(b"B" * 4096)
        sig = smbprobe._sig(other)
        with open(other, "ab") as f:
            f.write(b"B")
        smbprobe._remember_ok(other, sig)
        self.assertNotIn(tuple(sig[:4]), smbprobe._ok_inodes)
        smbprobe._remember_ok(other, smbprobe._sig(other))
        self.assertIn(tuple(smbprobe._sig(other)[:4]), smbprobe._ok_inodes)


class Uprobes(unittest.TestCase):
    """5: de dónde sale la lista de uprobes registrados."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.lib = os.path.join(self.tmp, "libx.so")
        with open(self.lib, "wb") as f:
            f.write(b"x")
        st = os.stat(self.lib)
        self.key = (st.st_dev, st.st_ino)
        saved = dict(uprobes._cache)
        self.addCleanup(lambda: (uprobes._cache.clear(), uprobes._cache.update(saved)))

    def test_tracefs_lines(self):
        text = (f"p:uprobes/p_x_0x9f0d0 {self.lib}:0x000000000009f0d0\n"
                f"r:uprobes/r_x {self.lib}:0x10(0x2000) arg1=%ax\n"
                "p:kprobes/k do_sys_open\nbasura\n")
        self.assertEqual(uprobes.parse_events(text), [(self.lib, 0x9F0D0), (self.lib, 0x10)])
        base = os.path.join(self.tmp, "tracing")
        os.makedirs(base)
        with open(os.path.join(base, "uprobe_events"), "w") as f:
            f.write(text)
        self.assertEqual(uprobes.from_tracefs((base,)), {(*self.key, 0x9F0D0), (*self.key, 0x10)})

    def test_links_perf_event_and_uprobe_multi(self):
        path = self.lib.encode()

        def perf(fd, info):
            if struct.unpack_from("<Q", info, 24)[0]:
                ctypes.memmove(struct.unpack_from("<Q", info, 24)[0], path + b"\0", len(path) + 1)
                struct.pack_into("<I", info, 16, uprobes.PERF_UPROBE)
                struct.pack_into("<I", info, 36, 0x1234)
            struct.pack_into("<I", info, 0, uprobes.LINK_PERF_EVENT)

        def multi(fd, info):
            struct.pack_into("<I", info, 0, uprobes.LINK_UPROBE_MULTI)
            struct.pack_into("<I", info, 52, 2)
            p, o = struct.unpack_from("<QQ", info, 16)
            if p:
                ctypes.memmove(p, path + b"\0", len(path) + 1)
                ctypes.memmove(o, struct.pack("<QQ", 0x40, 0x80), 16)
        with mock.patch.object(uprobes, "_link_info", perf):
            self.assertEqual(uprobes.link_sites(3), {(*self.key, 0x1234)})
        with mock.patch.object(uprobes, "_link_info", multi):
            self.assertEqual(uprobes.link_sites(3), {(*self.key, 0x40), (*self.key, 0x80)})

    def test_a_perf_descriptor_with_bpf(self):
        path = self.lib.encode()

        def bpf(cmd, attr):
            self.assertEqual(cmd, uprobes.BPF_TASK_FD_QUERY)
            self.assertEqual(struct.unpack_from("<II", attr, 0), (321, 7))
            ctypes.memmove(struct.unpack_from("<Q", attr, 16)[0], path + b"\0", len(path) + 1)
            struct.pack_into("<IQ", attr, 28, uprobes.FD_URETPROBE, 0x55)
            return 0
        with mock.patch.object(uprobes, "_bpf", bpf):
            self.assertEqual(uprobes.task_fd_site(321, 7), (*self.key, 0x55))

    def test_a_missing_site_rebuilds_the_list_at_most_once_a_second(self):
        built = []

        def src():
            built.append(1)
            return {(1, 2, 3)} if len(built) > 1 else set()
        with mock.patch.object(uprobes, "from_tracefs", src), mock.patch.object(uprobes, "from_links", set), \
                mock.patch.object(uprobes, "from_perf_fds", set), mock.patch.object(uprobes.sys, "platform", "linux"):
            uprobes._cache.update(at=None, sites=frozenset())
            self.assertFalse(uprobes.registered(1, 2, 3, now=100.0))           # la primera lista: no está
            self.assertFalse(uprobes.registered(1, 2, 3, now=100.5))           # antes de un segundo, no se rehace
            self.assertEqual(len(built), 1)
            self.assertTrue(uprobes.registered(1, 2, 3, now=101.5))            # rehecha: ya está
            self.assertTrue(uprobes.registered(1, 2, 3, now=101.6))
            self.assertEqual(len(built), 2)
            uprobes.registered(1, 2, 3, now=101.5 + uprobes.TTL_S + 1)         # pasado el plazo, se rehace
            self.assertEqual(len(built), 3)

if __name__ == "__main__":
    unittest.main()

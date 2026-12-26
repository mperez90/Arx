"""0.1.2 · cgvista4: un montaje nuevo del cgroup2 del sistema (mount(2) o fsopen + FSCONFIG_CMD_CREATE) se niega a
quien no es pid 1 ni Arx: por mount(2), antes de que cambien las opciones (sb_mount ve el tipo); por cualquier camino,
en sb_set_mnt_opts, justo después de get_tree (el montaje falla). El gate lo apunta; las opciones las repone el
guardián, con su propio aviso del núcleo, y si estaba parado, lo primero al volver.

Sin núcleo: los programas en el intérprete por bytes de test_0112_setlinks y bpf(2) simulado para la carga.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_0112_lanzamiento_setattr import run_prog  # noqa: E402
from test_0112_setlinks import ByteVM  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402

from arx import cgroupfs, tpmseal  # noqa: E402
from arx.modules import bpflsm, bpfring, selfprotect  # noqa: E402

OFF = {"s_magic": 96, "s_dev": 16, "nsproxy": 100, "cgroup_ns": 40, "cgns_inum": 8}
MAPS = {"protect": 3, "state": 4, "tries": 5}
KEYS = {"protect": 4, "state": 4, "tries": 4}
GUARD, ROOT, DEV, NOW = 500, 4242, 0x1B, 5_000_000_000
B = bpflsm


def _vm(pid, window=0, ns=B.INIT_CGROUP_NS):
    """La tarea en 0x6000, en el espacio de cgroups `ns` (el inicial, si no se dice)."""
    tables = {"protect": {struct.pack("<I", GUARD): struct.pack("<I", B.ROLE_GUARD)},
              "state": {struct.pack("<I", 0): struct.pack("<QQ", window, 0)}}
    vm = ByteVM(MAPS, tables, KEYS, pid, task=[0x6000])
    vm.put(0x6000 + OFF["nsproxy"], 8, 0x6100)
    vm.put(0x6100 + OFF["cgroup_ns"], 8, 0x6200)
    vm.put(0x6200 + OFF["cgns_inum"], 4, ns)
    base = vm.helper
    vm.helper = lambda n, r: 0x6000 if n == B.HELPER_CURRENT_TASK_BTF else base(n, r)
    return vm, tables


class TheNewMountAfterGetTree(unittest.TestCase):
    """sb_set_mnt_opts con el superbloque de cgroup2 del sistema."""

    def kernel(self, pid, magic=B.CGROUP2_MAGIC, dev=DEV, sb=True, window=0, arg=0, ns=B.INIT_CGROUP_NS):
        vm, tables = _vm(pid, window, ns)
        base = vm.helper
        vm.helper = lambda n, r: NOW if n == B.HELPER_KTIME else base(n, r)
        ctx, block = 0x1000, 0x4000
        vm.put(ctx + 8 * arg, 8, block if sb else 0)
        vm.put(block + OFF["s_magic"], 8, magic)
        vm.put(block + OFF["s_dev"], 4, dev)
        code = B.cg2opts_program(OFF, MAPS["protect"], MAPS["state"], MAPS["tries"], arg, DEV)
        return run_prog(code, ctx, vm), tables

    def test_root_cannot_keep_it(self):
        got, tables = self.kernel(ROOT)
        self.assertEqual(got, "deny")
        self.assertIn(B.try_key(ROOT, B.CGOPTS_MARK), tables.get("tries", {}))
        self.assertEqual(self.kernel(ROOT, arg=2)[0], "deny")

    def test_pid_1_arx_and_the_window(self):
        self.assertEqual(self.kernel(1)[0], "allow")             # systemd al arrancar
        self.assertEqual(self.kernel(GUARD)[0], "allow")
        self.assertEqual(self.kernel(ROOT, window=NOW + 1)[0], "allow")

    def test_from_another_cgroup_namespace(self):
        """systemd-nspawn tras su unshare, un contenedor con su espacio: el mismo superbloque, pero sus opciones no
        cambian desde ahí (apply_cgroup_root_flags solo en init_cgroup_ns)."""
        got, tables = self.kernel(ROOT, ns=4026532111)
        self.assertEqual(got, "allow")
        self.assertEqual(tables.get("tries", {}), {})

    def test_other_superblocks(self):
        self.assertEqual(self.kernel(ROOT, magic=0xEF53)[0], "allow")
        self.assertEqual(self.kernel(ROOT, dev=DEV + 1)[0], "allow")    # otro s_dev (cgroup2 solo tiene uno en
        # todo el sistema: el de un contenedor es el mismo, y lo distingue su espacio de cgroups)
        self.assertEqual(self.kernel(ROOT, sb=False)[0], "allow")


TYPE_AT, FLAGS = 0x2800, 3


class TheNewMountBeforeGetTree(unittest.TestCase):
    """sb_mount(dev, path, type, flags, data) de un cgroup2 nuevo desde el espacio de cgroups inicial."""

    def kernel(self, pid, fstype=b"cgroup2", flags=0, ns=B.INIT_CGROUP_NS, window=0, nsproxy=True, typed=True):
        vm, tables = _vm(pid, window)
        task, nsp, cgns = 0x6000, 0x6100, 0x6200
        base = vm.helper

        def helper(n, r):
            if n == B.HELPER_KTIME:
                return NOW
            if n == B.HELPER_CURRENT_TASK_BTF:
                return task
            if n == B.HELPER_PROBE_READ_KERNEL_STR:
                for i in range(r[2]):
                    c = vm.get(r[3] + i, 1)
                    vm.put(r[1] + i, 1, c)
                    if c == 0:
                        return i + 1
                return r[2]
            return base(n, r)
        vm.helper = helper
        vm.put(task + OFF["nsproxy"], 8, nsp if nsproxy else 0)
        vm.put(nsp + OFF["cgroup_ns"], 8, cgns)
        vm.put(cgns + OFF["cgns_inum"], 4, ns)
        ctx = 0x1000
        vm.put(ctx + 8 * 2, 8, TYPE_AT if typed else 0)
        for i, c in enumerate(fstype + b"\0"):
            vm.put(TYPE_AT + i, 1, c)
        vm.put(TYPE_AT + len(fstype) + 1, 8, 0x4141414141414141)   # lo que hay detrás no cuenta
        vm.put(ctx + 8 * FLAGS, 8, flags)
        code = B.newcg2_program(OFF, MAPS["protect"], MAPS["state"], MAPS["tries"], 2, FLAGS)
        return run_prog(code, ctx, vm), tables

    def test_root_cannot_mount_it(self):
        got, tables = self.kernel(ROOT)
        self.assertEqual(got, "deny")
        self.assertIn(B.try_key(ROOT, B.CGOPTS_MARK), tables.get("tries", {}))
        self.assertEqual(self.kernel(ROOT, flags=0x0E)[0], "deny")     # nosuid,nodev,noexec: sigue siendo nuevo

    def test_what_mounts_nothing_new(self):
        for flags in (B.MS_REMOUNT, B.MS_BIND, B.MS_MOVE, 1 << 18, B.MS_REMOUNT | B.MS_BIND):
            self.assertEqual(self.kernel(ROOT, flags=flags)[0], "allow", flags)

    def test_other_types(self):
        for t in (b"cgroup", b"tmpfs", b"cgroup2x", b"cgroup3", b"", b"c"):
            self.assertEqual(self.kernel(ROOT, fstype=t)[0], "allow", t)
        self.assertEqual(self.kernel(ROOT, typed=False)[0], "allow")

    def test_from_a_cgroup_namespace_of_its_own(self):
        """Un contenedor con su espacio de cgroups monta su propio cgroup2 (otro superbloque)."""
        self.assertEqual(self.kernel(ROOT, ns=4026532111)[0], "allow")
        self.assertEqual(self.kernel(ROOT, nsproxy=False)[0], "allow")   # una tarea que sale

    def test_pid_1_arx_and_the_window(self):
        self.assertEqual(self.kernel(1)[0], "allow")
        self.assertEqual(self.kernel(GUARD)[0], "allow")
        self.assertEqual(self.kernel(ROOT, window=NOW + 1)[0], "allow")


class TheGateLoadsThem(unittest.TestCase):
    BASE = {"kill": 1, "ptrace": 2, "open": 3, "tgid": 2000, "f_mode": 20, "f_inode": 32, "i_sb": 40, "i_ino": 64,
            "s_magic": 96, "s_dev": 16, **{k: 8 for k in B.MOUNT_KEYS}}
    FULL = {"mount": 11, "mount_arg": 1, "mount_flags_arg": 3, "mount_type_arg": 2, "cgroup_ns": 40, "cgns_inum": 8,
            "sb_set_mnt_opts": 14, "sb_set_mnt_opts_arg": 0}

    def guard(self, off, dev=27):
        loaded = []
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(B, "BTF", lambda data: None), \
                mock.patch.object(B, "self_offsets", lambda btf: off), \
                mock.patch.object(B, "map_create", lambda *a, **k: 100), \
                mock.patch.object(B, "prog_load", lambda code, hook, name: (loaded.append((name, hook)) or 200, "")), \
                mock.patch.object(B, "attach", lambda fd: 300), \
                mock.patch.object(cgroupfs, "cgroup2_dev", lambda paths=None: dev):
            g = B.SelfGuard(f.name)
        return g, loaded

    def test_both(self):
        g, loaded = self.guard({**self.BASE, **self.FULL})
        self.assertIn((b"arx_self_cg2op", 14), loaded)
        self.assertIn((b"arx_self_cg2mn", 11), loaded)
        self.assertEqual(g.cg2opts_guarded, ["sb_set_mnt_opts", "sb_mount"])

    def test_without_the_device_no_set_mnt_opts(self):
        """Sin saber cuál es el superbloque del sistema, negaría también el cgroup2 de los contenedores: no se carga."""
        g, loaded = self.guard({**self.BASE, **self.FULL}, dev=None)
        self.assertEqual(g.cg2opts_guarded, ["sb_mount"])

    def test_without_what_they_need(self):
        g, _loaded = self.guard({**self.BASE, **self.FULL, "sb_set_mnt_opts_arg": None, "mount_type_arg": None})
        self.assertEqual(g.cg2opts_guarded, [])
        g, _loaded = self.guard({**self.BASE, **self.FULL, "cgns_inum": None, "sb_set_mnt_opts": None})
        self.assertEqual(g.cg2opts_guarded, [])

    def test_the_rest_goes_on_if_the_kernel_says_no(self):
        def load(code, hook, name):
            if name in (b"arx_self_cg2op", b"arx_self_cg2mn"):
                raise B.BpfError("EINVAL")
            return 200, ""
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(B, "BTF", lambda data: None), \
                mock.patch.object(B, "self_offsets", lambda btf: {**self.BASE, **self.FULL}), \
                mock.patch.object(B, "map_create", lambda *a, **k: 100), \
                mock.patch.object(B, "prog_load", load), mock.patch.object(B, "attach", lambda fd: 300), \
                mock.patch.object(cgroupfs, "cgroup2_dev", lambda paths=None: 27):
            g = B.SelfGuard(f.name)
        self.assertEqual(g.cg2opts_guarded, [])
        self.assertEqual(g.mounts_guarded, ["mount"])


class WhereTheyAre(unittest.TestCase):
    def btf(self, set_params, mount_params, cgns=True):
        b = BTFBuilder()
        u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        ptr = b.add("", 2, 0, u64)
        b.struct_("task_struct", 4096, [("tgid", u64, 2000 * 8), ("nsproxy", ptr, 1500 * 8)])
        b.struct_("file", 256, [("f_mode", u64, 20 * 8), ("f_inode", ptr, 32 * 8)])
        b.struct_("inode", 256, [("i_sb", ptr, 40 * 8), ("i_ino", u64, 64 * 8)])
        b.struct_("super_block", 256, [("s_dev", u64, 16 * 8), ("s_magic", u64, 96 * 8)])
        b.struct_("nsproxy", 64, [("mnt_ns", ptr, 24 * 8)] + ([("cgroup_ns", ptr, 48 * 8)] if cgns else []))
        b.struct_("ns_common", 24, [("inum", u64, 16 * 8)])
        nsc = b.n
        b.struct_("mnt_namespace", 256, [("ns", nsc, 0)])
        b.struct_("cgroup_namespace", 64, [("ns", nsc, 8 * 8)])
        for name in B.SELF_HOOKS:
            b.add(name, 12, 0, b.add("", 13, 0, 0))
        for hook, params in (("bpf_lsm_sb_mount", mount_params), ("bpf_lsm_sb_set_mnt_opts", set_params)):
            proto = b.add("", 13, len(params), 0, b"".join(struct.pack("<II", b.s(p), ptr) for p in params))
            b.add(hook, 12, 0, proto)
        return B.BTF(b.blob())

    def test_from_the_names_of_the_btf(self):
        off = B.self_offsets(self.btf(["sb", "mnt_opts", "kern_flags", "set_kern_flags"],
                                      ["dev_name", "path", "type", "flags", "data"]))
        self.assertIsNotNone(off["sb_set_mnt_opts"])
        self.assertEqual((off["sb_set_mnt_opts_arg"], off["mount_type_arg"], off["mount_flags_arg"]), (0, 2, 3))
        self.assertEqual((off["cgroup_ns"], off["cgns_inum"]), (48, 8 + 16))
        off = B.self_offsets(self.btf(["mnt_opts", "sb"], ["type", "path"], cgns=False))
        self.assertEqual((off["sb_set_mnt_opts_arg"], off["mount_type_arg"], off["cgroup_ns"]), (1, 0, None))


RING, LOST, LOST_AT = 20, 21, 0x8000


def _ringed(vm, sent, full=False):
    """El ringbuf (helper 130) en el intérprete: guarda cada registro; lleno, -EAGAIN."""
    base = vm.helper

    def helper(n, r):
        if n == bpfring.HELPER_RINGBUF_OUTPUT:
            if full:
                return (-11) & ((1 << 64) - 1)
            sent.append(bytes(vm.get(r[2] + i, 1) for i in range(r[3])))
            return 0
        if n == B.HELPER_COMM:
            for i, c in enumerate(b"mount\0".ljust(r[2], b"\0")):
                vm.put(r[1] + i, 1, c)
            return 0
        if n == B.HELPER_MAP_LOOKUP and r[1] == ("map", LOST):
            return LOST_AT
        return base(n, r)
    vm.helper = helper


class TheKernelTellsTheGate(unittest.TestCase):
    """Con el ringbuf urgente, sb_set_mnt_opts y sb_remount del cgroup2 del sistema lo dicen al gate en el acto:
    {KIND_CG2_OPTIONS, tgid, gancho, 0, comm}. Lleno, se cuenta en el mapa de perdidos."""

    def kernel(self, prog, pid, full=False, magic=B.CGROUP2_MAGIC, ns=B.INIT_CGROUP_NS):
        vm, tables = _vm(pid, ns=ns)
        vm.maps = {**MAPS, "lost": LOST}
        vm.keysize = {**KEYS, "lost": 4}
        tables["lost"] = {struct.pack("<I", 0): struct.pack("<Q", 0)}
        sent = []
        _ringed(vm, sent, full)
        ktime = vm.helper
        vm.helper = lambda n, r: NOW if n == B.HELPER_KTIME else ktime(n, r)
        ctx, block = 0x1000, 0x4000
        vm.put(ctx, 8, block)
        vm.put(block + OFF["s_magic"], 8, magic)
        vm.put(block + OFF["s_dev"], 4, DEV)
        code = prog(OFF, MAPS["protect"], MAPS["state"], MAPS["tries"], 0, DEV, (RING, LOST))
        got = run_prog(code, ctx, vm)
        return got, sent, vm

    def test_a_new_mount_is_told_and_denied(self):
        got, sent, _vm_ = self.kernel(B.cg2opts_program, ROOT)
        self.assertEqual(got, "deny")
        self.assertEqual(len(sent), 1)
        kind, pid, hook, pad = struct.unpack_from("<IIII", sent[0], 0)
        self.assertEqual((kind, pid, hook, pad, len(sent[0])), (bpfring.KIND_CG2_OPTIONS, ROOT, B.CG2_HOOK_MOUNT, 0,
                                                                  B.CG2_EVENT_SIZE))
        self.assertEqual(sent[0][16:21], b"mount")

    def test_also_what_passes(self):
        """pid 1 y Arx pasan, y también se dice: el gate mira si cambiaron."""
        for pid in (1, GUARD):
            got, sent, _vm_ = self.kernel(B.cg2opts_program, pid)
            self.assertEqual((got, len(sent)), ("allow", 1), pid)
        got, sent, _vm_ = self.kernel(B.remount_program, 1)
        self.assertEqual((got, struct.unpack_from("<I", sent[0], 8)[0]), ("allow", B.CG2_HOOK_REMOUNT))

    def test_a_new_mount_from_another_cgroup_namespace_passes(self):
        """Comparte el superbloque pero no le cambia las opciones."""
        got, sent, _vm_ = self.kernel(B.cg2opts_program, ROOT, ns=4026532111)
        self.assertEqual((got, sent), ("allow", []))

    def test_a_remount_from_another_cgroup_namespace_does_not(self):
        """Un remontaje desde un contenedor con su espacio de cgroups le cambiaría el superbloque a todo el sistema."""
        got, sent, _vm_ = self.kernel(B.remount_program, ROOT, ns=4026532111)
        self.assertEqual((got, len(sent)), ("deny", 1))
        self.assertEqual(struct.unpack_from("<III", sent[0], 0), (bpfring.KIND_CG2_OPTIONS, ROOT, B.CG2_HOOK_REMOUNT))

    def test_not_for_other_filesystems(self):
        for prog in (B.cg2opts_program, B.remount_program):
            got, sent, _vm_ = self.kernel(prog, ROOT, magic=0xEF53)
            self.assertEqual((got, sent), ("allow", []))

    def test_a_full_ring_is_counted(self):
        got, sent, vm = self.kernel(B.cg2opts_program, ROOT, full=True)
        self.assertEqual((got, sent), ("deny", []))
        self.assertEqual(vm.get(LOST_AT, 8), 1)

    def test_without_a_ring_nothing_is_sent(self):
        code = B.cg2opts_program(OFF, 3, 4, 5, 0, DEV)
        self.assertNotIn(bpfring.HELPER_RINGBUF_OUTPUT,
                         {imm for op, _r, _o, imm in (struct.unpack_from("<BBhi", code, k)
                                                      for k in range(0, len(code), 8)) if op == 0x85})


def _record(pid, hook=B.CG2_HOOK_MOUNT, comm=b"mount"):
    return struct.pack("<IIII", bpfring.KIND_CG2_OPTIONS, pid, hook, 0) + comm.ljust(16, b"\0")


class _Sync:
    """threading.Thread y Timer que corren en el acto (o, con `held`, que no corren: el que está en marcha)."""

    def __init__(self, made, held=False):
        self.made, self.held = made, held

    def thread(self, target=None, name=None, daemon=None, args=(), kwargs=None):
        return self._one(lambda: target(*args, **(kwargs or {})))

    def timer(self, delay, fn, args=(), kwargs=None):
        return self._one(lambda: fn(*args, **(kwargs or {})))

    def _one(self, run):
        sync = self

        class One:
            daemon = True

            def start(self):
                sync.made.append(run)
                if not sync.held:
                    run()
        return One()


class TheGateOnlyNotes(unittest.TestCase):
    """El aviso del núcleo, en el gate: solo lo apunta en su cadena, juntado por (pid, gancho): cuántas veces, si las
    opciones cambiaron y si el guardián estaba para reponerlas. Nunca reconfigura el superbloque."""

    def setUp(self):
        self.made, self.opts = [], ["nsdelegate"]
        for p in (mock.patch.object(cgroupfs, "restore_options", side_effect=AssertionError("el gate repuso")),
                  mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: list(self.opts)),
                  mock.patch.object(selfprotect, "arx_procs", lambda root=None: {500: 1}),
                  mock.patch.object(selfprotect.threading, "Timer", _Sync(self.made, held=True).timer)):
            p.start()
            self.addCleanup(p.stop)

    def seen(self, k):
        return [e for e in k.events if e["action"] == "self_cgroup_options_seen"]

    def flush(self):
        for run in self.made:
            run()

    def test_noted_with_who_and_whether_they_changed(self):
        k = selfprotect.Keeper({})
        k._cg_urgent(_record(4242))
        self.opts = []                                # cambiaron
        with mock.patch.object(selfprotect, "guard_running", lambda: True):
            self.flush()
        ev = self.seen(k)
        self.assertEqual((ev[0]["by"], ev[0]["guardian"], ev[0]["changed"], ev[0]["n"]),
                         ({"pid": 4242, "comm": "mount", "hook": "mount"}, True, True, 1))
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "low")
        self.assertIn("el guardián de Arx las repone", f["detail"])

    def test_an_attempt_that_changed_nothing_is_said_as_such(self):
        k = selfprotect.Keeper({})
        k._cg_urgent(_record(4242, B.CG2_HOOK_REMOUNT))
        with mock.patch.object(selfprotect, "guard_running", lambda: False):
            self.flush()
        f = selfprotect.findings(self.seen(k))[0]
        self.assertEqual(f["sev"], "low")
        self.assertIn("intentó volver a montar cgroup2 (1 vez/veces): no cambió nada", f["detail"])

    def test_with_the_guardian_stopped_it_is_said(self):
        k = selfprotect.Keeper({})
        k._cg_urgent(_record(4242, B.CG2_HOOK_REMOUNT, b"remount"))
        self.opts = []
        with mock.patch.object(selfprotect, "guard_running", lambda: False):
            self.flush()
        f = selfprotect.findings(self.seen(k))[0]
        self.assertEqual(f["sev"], "high")
        self.assertIn("con el guardián de Arx parado: las repone lo primero al volver", f["detail"])

    def test_a_burst_is_one_note(self):
        k = selfprotect.Keeper({})
        for _ in range(500):
            k._cg_urgent(_record(4242, B.CG2_HOOK_REMOUNT))
        k._cg_urgent(_record(4243))
        self.assertEqual(len(self.made), 1, "un solo apunte pendiente")
        with mock.patch.object(selfprotect, "guard_running", lambda: True):
            self.flush()
        self.assertEqual(sorted((e["by"]["pid"], e["n"]) for e in self.seen(k)), [(4242, 500), (4243, 1)])

    def test_the_gate_notes_the_options_of_this_boot_when_it_loads(self):
        """Si el gate llega antes que el guardián, la base de este arranque es la suya (si nadie la apuntó aún)."""
        k = selfprotect.Keeper({})
        seen = []
        with mock.patch.object(bpflsm, "SelfGuard", lambda ring=None: mock.Mock()), \
                mock.patch.object(k, "_urgent", lambda: None), \
                mock.patch.object(selfprotect, "cg_kind", lambda: None), \
                mock.patch.object(selfprotect, "_cg2_base", seen.append):
            k._load_guard()
        self.assertEqual(seen, [["nsdelegate"]])
        seen.clear()
        with mock.patch.object(bpflsm, "SelfGuard", lambda ring=None: mock.Mock()), \
                mock.patch.object(k, "_urgent", lambda: None), \
                mock.patch.object(selfprotect, "cg_kind", lambda: "ns"), \
                mock.patch.object(selfprotect, "_cg2_base", seen.append):
            k._load_guard()
        self.assertEqual(seen, [], "en un contenedor, no")

    def test_not_systemd_nor_arx_nor_short_records(self):
        k = selfprotect.Keeper({})
        k._cg_urgent(_record(1))                     # pid 1: systemd pasa, y no se apunta
        k._cg_urgent(_record(500))                   # el guardián, al reponer
        k._cg_urgent(_record(4242)[:8])
        self.flush()
        self.assertEqual((self.made, self.seen(k)), ([], []))


class TheGuardianAnswersAtOnce(unittest.TestCase):
    """El guardián: al arrancar, lo primero, las opciones de este arranque (lo que cambió mientras no estaba);
    después, su propio aviso del núcleo (Cg2Watch, a su ringbuf urgente), que repone en el acto, con un solo repaso en
    marcha (lo que llega mientras tanto se junta con él)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = tempfile.mkdtemp()                 # la llave de la base y el arranque en que se apuntó
        self.addCleanup(shutil.rmtree, self.state, True)
        ps = [mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.state})]
        ps += [mock.patch.dict(known, {}, clear=True) for known in (tpmseal._keys, tpmseal._fresh)]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)
        selfprotect._cgopts.update(opts=None, told=None, at=None)
        self.addCleanup(selfprotect._cgopts.update, {"opts": None, "told": None, "at": None})
        selfprotect._cgwatch.update(watch=None, why=None)
        self.addCleanup(selfprotect._cgwatch.update, {"watch": None, "why": None})
        selfprotect._cgpend.update(by=None, busy=False, n=0)
        self.addCleanup(selfprotect._cgpend.update, {"by": None, "busy": False, "n": 0})
        self.now = ["nsdelegate", "memory_recursiveprot"]
        self.put, self.said, self.handlers, self.lost, self.made, self.slept = [], [], {}, [], [], []

        def restore(want):
            self.put.append(list(want))
            self.now = list(want)
            return list(want)

        class Disp:
            def on(_s, kind, fn):
                self.handlers[kind] = fn

            def on_lost(_s, fn, key=None):
                self.lost.append(fn)
        self.watch = mock.Mock(hooks=["sb_set_mnt_opts", "sb_remount"])
        for p in (mock.patch.object(selfprotect.config, "run_dir", lambda: __import__("pathlib").Path(self.d)),
                  mock.patch.object(selfprotect, "_boot_id", lambda: "boot-1"),
                  mock.patch.object(selfprotect.sys, "platform", "linux"),
                  mock.patch.object(selfprotect.os, "geteuid", lambda: 0, create=True),
                  mock.patch.object(selfprotect, "cg_kind", lambda: None),
                  mock.patch.object(selfprotect, "_cg2_expected", lambda: []),
                  mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: list(self.now)),
                  mock.patch.object(cgroupfs, "restore_options", restore),
                  mock.patch.object(selfprotect.vitals, "report", self.said.append),
                  mock.patch.object(bpfring, "urgent", lambda: (mock.Mock(fd=5, lost_fd=6), Disp())),
                  mock.patch.object(bpflsm, "Cg2Watch", lambda ring: self.watch),
                  mock.patch.object(selfprotect.threading, "Thread", _Sync(self.made).thread),
                  mock.patch.object(selfprotect.time, "sleep", lambda s: self.slept.append(s))):
            p.start()
            self.addCleanup(p.stop)

    def test_a_mount_is_put_back_at_once(self):
        self.assertIsNone(selfprotect.guardian_cg_watch())
        self.assertEqual(self.put, [], "al arrancar, como estaban")
        self.now = []
        self.handlers[bpfring.KIND_CG2_OPTIONS](_record(4242))
        self.assertEqual(self.put, [["memory_recursiveprot", "nsdelegate"]])
        self.assertEqual(self.said[0]["sev"], "high")
        self.assertIn("cuando mount, pid 4242, volvió a montar cgroup2", self.said[0]["detail"])
        self.now = []
        self.handlers[bpfring.KIND_CG2_OPTIONS](_record(4242))   # otra vez, en el acto: sin esperar al repaso
        self.assertEqual(len(self.put), 2)

    def test_what_it_puts_back_itself_and_short_records(self):
        selfprotect.guardian_cg_watch()
        self.now = []
        self.handlers[bpfring.KIND_CG2_OPTIONS](_record(os.getpid()))
        self.handlers[bpfring.KIND_CG2_OPTIONS](_record(4242)[:8])
        self.assertEqual((self.put, self.made), ([], []))

    def test_again_soon_after_the_notice(self):
        """El remontaje avisa antes de cambiarlas: en el acto y a los CG2_RECHECK_S."""
        selfprotect.guardian_cg_watch()
        real_sleep = self.slept.append

        def sleep(s):
            real_sleep(s)
            if len(self.slept) == 1:
                self.now = []                          # cambian después del aviso
        with mock.patch.object(selfprotect.time, "sleep", sleep):
            self.handlers[bpfring.KIND_CG2_OPTIONS](_record(4242, B.CG2_HOOK_REMOUNT))
        self.assertEqual(len(self.put), 1)
        done, at = 0.0, []
        for s in self.slept:
            done += s
            at.append(round(done, 3))
        self.assertEqual(at, [0.0, *selfprotect.CG2_RECHECK_S])

    def test_a_burst_is_one_round(self):
        selfprotect.guardian_cg_watch()
        with mock.patch.object(selfprotect.threading, "Thread", _Sync(self.made, held=True).thread):
            for _ in range(500):
                self.handlers[bpfring.KIND_CG2_OPTIONS](_record(4242, B.CG2_HOOK_REMOUNT))
        self.assertEqual(len(self.made), 1, "un solo repaso en marcha")
        self.assertEqual(selfprotect._cgpend["by"]["pid"], 4242)

    def test_a_notice_during_the_last_round_gets_another(self):
        """Un aviso que llega con las opciones ya leídas en la última vuelta (y la serie aún en marcha): otra vuelta."""
        selfprotect.guardian_cg_watch()
        handler = self.handlers[bpfring.KIND_CG2_OPTIONS]
        rounds = []
        real = selfprotect.cg_options_findings

        def look(force=False, by=None):
            rounds.append(1)
            got = real(force=force, by=by)
            if len(rounds) == 1 + len(selfprotect.CG2_RECHECK_S):     # la última mirada de la primera vuelta
                self.now = []                                       # otro montaje cambia las opciones…
                handler(_record(4243))                              # …y su aviso llega con la serie en marcha
            return got
        with mock.patch.object(selfprotect, "cg_options_findings", look):
            handler(_record(4242))
        self.assertEqual(len(rounds), 2 * (1 + len(selfprotect.CG2_RECHECK_S)), "otra vuelta")
        self.assertEqual(self.put, [["memory_recursiveprot", "nsdelegate"]])
        self.assertFalse(selfprotect._cgpend["busy"])

    def test_lost_records_mean_a_look_at_once(self):
        selfprotect.guardian_cg_watch()
        self.now = []
        self.lost[0](3)
        self.assertEqual(len(self.put), 1)

    def test_first_thing_when_it_comes_back(self):
        """El gate lo apuntó con el guardián parado; al volver, lo primero, las de este arranque."""
        selfprotect.guardian_cg_watch()               # el primero de este arranque: la base
        self.now = []                                 # cambiaron con el guardián parado
        selfprotect._cgopts.update(opts=None, told=None, at=None)
        selfprotect._cgwatch.update(watch=None, why=None)
        order = []
        with mock.patch.object(bpfring, "urgent", lambda: order.append("aviso") or (None, None)):
            with mock.patch.object(cgroupfs, "restore_options",
                                   lambda want: order.append("repone") or list(want)):
                selfprotect.guardian_cg_watch()
        self.assertEqual(order, ["repone", "aviso"])

    def test_the_ring_and_the_watch_are_made_as_arx(self):
        """El ringbuf y los programas del aviso se crean dentro de creating_bpf: el gate los tiene por de Arx."""
        inside, made = [False], []

        @contextlib.contextmanager
        def creating():
            inside[0] = True
            try:
                yield None
            finally:
                inside[0] = False

        class Disp:
            def on(_s, kind, fn):
                pass

            def on_lost(_s, fn, key=None):
                pass

        def urgent():
            made.append(("ringbuf", inside[0]))
            return mock.Mock(fd=5, lost_fd=6), Disp()

        def watch(ring):
            made.append(("Cg2Watch", inside[0]))
            return self.watch
        with mock.patch.object(selfprotect, "creating_bpf", creating), mock.patch.object(bpfring, "urgent", urgent), \
                mock.patch.object(bpflsm, "Cg2Watch", watch):
            self.assertIsNone(selfprotect.guardian_cg_watch())
        self.assertEqual(made, [("ringbuf", True), ("Cg2Watch", True)])

    def test_without_a_ring_the_round_stays(self):
        with mock.patch.object(bpfring, "urgent", lambda: (None, None)), \
                mock.patch.object(bpfring, "why", lambda: "no BPF"):
            self.assertEqual(selfprotect.guardian_cg_watch(), "no BPF")


class TheGuardiansWatch(unittest.TestCase):
    """bpflsm.Cg2Watch: el mismo aviso, del superbloque de cgroup2 del sistema, sin decidir nada."""

    def run_watch(self, pid, magic=B.CGROUP2_MAGIC, dev=DEV, ns=B.INIT_CGROUP_NS, hook=B.CG2_HOOK_MOUNT):
        vm, tables = _vm(pid, ns=ns)
        vm.maps = {**MAPS, "lost": LOST}
        vm.keysize = {**KEYS, "lost": 4}
        tables["lost"] = {struct.pack("<I", 0): struct.pack("<Q", 0)}
        sent = []
        _ringed(vm, sent, False)
        ctx, block = 0x1000, 0x4000
        vm.put(ctx, 8, block)
        vm.put(block + OFF["s_magic"], 8, magic)
        vm.put(block + OFF["s_dev"], 4, dev)
        got = run_prog(B.cg2watch_program(OFF, 0, DEV, (RING, LOST), hook), ctx, vm)
        return got, sent

    def test_it_tells_and_lets_everything_pass(self):
        for pid in (1, GUARD, ROOT):
            got, sent = self.run_watch(pid)
            self.assertEqual(got, "allow", pid)
            self.assertEqual(len(sent), 1, pid)
            self.assertEqual(struct.unpack_from("<III", sent[0], 0), (bpfring.KIND_CG2_OPTIONS, pid,
                                                                      B.CG2_HOOK_MOUNT))

    def test_only_the_systems_cgroup2(self):
        self.assertEqual(self.run_watch(ROOT, ns=4026532111), ("allow", []))     # un montaje nuevo no las cambia
        self.assertEqual(self.run_watch(ROOT, magic=0xEF53), ("allow", []))
        self.assertEqual(self.run_watch(ROOT, dev=DEV + 1), ("allow", []))

    def test_a_remount_from_any_cgroup_namespace(self):
        got, sent = self.run_watch(ROOT, ns=4026532111, hook=B.CG2_HOOK_REMOUNT)
        self.assertEqual((got, len(sent)), ("allow", 1))
        self.assertEqual(struct.unpack_from("<III", sent[0], 0), (bpfring.KIND_CG2_OPTIONS, ROOT, B.CG2_HOOK_REMOUNT))


class NothingIsDeniedOnANormalBoot(unittest.TestCase):
    """Antes del gate no hay nada que niegue: los programas viven con el proceso del gate (no se fijan en bpffs). Y
    systemd (pid 1), que monta cgroup2 al arrancar, pasa siempre."""

    def test_they_are_not_pinned(self):
        def pin(*a, **k):
            raise AssertionError("fijado en bpffs")
        closed = []
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(B, "BTF", lambda data: None), \
                mock.patch.object(B, "self_offsets", lambda btf: {**TheGateLoadsThem.BASE, **TheGateLoadsThem.FULL,
                                                                   "sb_remount": 15, "sb_remount_arg": 0}), \
                mock.patch.object(B, "map_create", lambda *a, **k: 100), \
                mock.patch.object(B, "prog_load", lambda code, hook, name: (200 + hook, "")), \
                mock.patch.object(B, "attach", lambda fd: 1000 + fd), \
                mock.patch.object(B, "obj_pin", pin), \
                mock.patch.object(cgroupfs, "cgroup2_dev", lambda paths=None: 27):
            g = B.SelfGuard(f.name)
            for fd in (214, 211, 215):                 # sb_set_mnt_opts, sb_mount, sb_remount
                self.assertIn(fd, g.fds)
                self.assertIn(1000 + fd, g.fds)
            with mock.patch.object(B.os, "close", lambda fd: closed.append(fd)), \
                    mock.patch.object(g, "strict_writes", lambda on: None):
                g.close()
        self.assertTrue({214, 211, 215, 1214, 1211, 1215} <= set(closed))

    def test_systemd_mounting_cgroup2_at_boot(self):
        self.assertEqual(TheNewMountBeforeGetTree().kernel(1)[0], "allow")
        self.assertEqual(TheNewMountAfterGetTree().kernel(1)[0], "allow")


class WhatIsSaid(unittest.TestCase):
    def test_a_denied_mount_of_cgroup2(self):
        f = selfprotect.findings([{"at": 0, "action": "self_denied", "sender": ROOT, "comm": "mount", "uid": 0,
                                   "sig": B.CGOPTS_MARK, "n": 1, "target": 1}])[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("volver a montar cgroup2, que cambia las opciones de todo el sistema", f["detail"])
        self.assertIn("systemd (PID 1) pone las opciones de cgroup2 al arrancar", f["why"])
        self.assertIn("Si fue systemd-remount-fs (/sys/fs/cgroup en /etc/fstab), no se pierde nada", f["why"])


if __name__ == "__main__":
    unittest.main()

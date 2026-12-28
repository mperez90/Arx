"""Abrir una sesión no es un ataque (0.1.2): lo que systemd hace por su cuenta al empezar la sesión de cualquier cuenta, y
el equipo dado de alta con `arx remote` que entra con su llave.

El programa del guardián de módulos se ejecuta en una máquina de prueba; nada de esto toca el núcleo ni la red.
"""
import contextlib
import itertools
import json
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"),
                os.path.dirname(os.path.abspath(__file__))]

from test_0112_gaterelay import ByteVM  # noqa: E402

from arx.modules import bpfgrant, bpflsm, guard, integrity, kcover, kshield, modguard, procid, remote, selfprotect  # noqa: E402
from arx.modules import sensors  # noqa: E402

UID = 1003
EXE = struct.pack("<QII", 777, 0xfe00001, 4242) + struct.pack("<Q", 1_700_000_000)
WHO = {"mm": 8, "exe_file": 16, "f_inode": 24, "i_ino": 32, "i_sb": 40, "s_dev": 48, "ctime_sec": 56, "ctime_nsec": 64,
       "ctime_nsec_w": 4, "task_cred": 72, "cap_effective": 80, "real_parent": 88, "tgid": 96, "group_leader": 112,
       "start_boottime": 120, "attr_size": 152}
# quién es Arx (bpflsm.current_ident): el tgid y el comienzo del líder
OFF = {"arg": {"bpf": 0, "attr": 1}, "loginuid": 104, "who": WHO, "group_leader": WHO["group_leader"],
       "start": WHO["start_boottime"]}
SESSION, OWN_CG = 5001, 9009
MAPS = {"ids": 3, "procs": 4, "denied": 5, "state": 6, "loads": 7, "seq": 8, "marked": 9, "sessions": 10,
        "nonadmins": 11, "admins": 12, "slices": 13, "asked": 14}
KEYS = {"ids": 8, "sessions": 8, "procs": 16, "loads": 8, "asked": 8,
        **dict.fromkeys(("denied", "state", "seq", "marked", "nonadmins", "admins", "slices"), 4)}
# Dónde se decide y se apunta una carga (bpfgrant): en el gancho de la petición, o en el de la carga ya concedida, que la
# recibe o, en un núcleo anterior, la toma de lo que ese hilo pidió
VIAS = {"bpf": None, "load": {"arg": 1, "asks": False, "asked_fd": None},
        "alloc": {"arg": 0, "asks": True, "asked_fd": MAPS["asked"]}}
FDS = {k: MAPS[k] for k in ("marked", "sessions", "nonadmins", "admins", "slices")}


BIRTH = 7_000_000_123


def _insn(code, imm=0, regs=0):
    return struct.pack("<BBhi", code, regs, 0, imm)


ONE, ZERO, EXIT = _insn(0xB7, 1), _insn(0xB7, 0), _insn(0x95)
KTIME_COARSE = _insn(0x85, 160)
# Lo que `systemd --user` pregunta al arrancar, en su orden: (clase, instrucciones, lo demás de la petición que no es cero).
# 257 (Debian 13) y 252 (Rocky 9), grabado con strace; 255 (Ubuntu 24.04) y 249 (Ubuntu 22.04), de su fuente y la de libbpf
FIREWALL, MEMCG = (8, ONE + EXIT, {}), (1, KTIME_COARSE + EXIT, {})
BIND, IFACES = (18, ZERO + EXIT, {68: 10}), (8, ZERO + EXIT, {})      # 68: expected_attach_type = cgroup/connect4
ASKED = {"257": [FIREWALL, MEMCG, BIND, IFACES], "255": [FIREWALL, MEMCG, BIND, IFACES],
         "252": [FIREWALL], "249": [FIREWALL, BIND]}


class LoadVM(ByteVM):
    """Con la tarea por BTF, los cgroups y el registro de cargas entero: lo que se encuentra en él se cambia en su sitio. Y
    como el verificador del núcleo, no deja leer de la pila lo que el programa no ha escrito."""
    STACK = 0x7FFF0000

    def get(self, addr, size):
        if self.STACK - 512 <= addr < self.STACK:
            assert all(addr + i in self.mem for i in range(size)), f"sin escribir: [r10{addr - self.STACK}]"
        return super().get(addr, size)

    def helper(self, n, r):
        if n == bpflsm.HELPER_MAP_LOOKUP and self._name(r[1]) == "loads":
            got = super().helper(n, r)
            self.heap += modguard.LOADS_VALUE                      # el valor es mayor que el hueco de los demás mapas
            if got:
                key = bytes(self.mem.get(r[2] + i, 0) for i in range(KEYS["loads"]))
                self.__dict__.setdefault("held", []).append((got, key))
            return got
        if n == bpflsm.HELPER_CURRENT_TASK_BTF:
            return self.task[0]
        if n == bpflsm.HELPER_KTIME:
            return 100
        if n == modguard.HELPER_PROBE_READ_USER:
            if r[3] not in self.user:
                return -14 & self.M64
            for i, byte in enumerate(self.user[r[3]][:r[2]]):
                self.mem[r[1] + i] = byte
            return 0
        if n == modguard.HELPER_PROBE_READ_KERNEL and r[3] in self.__dict__.get("unread", ()):
            return -14 & self.M64
        if n == bpflsm.HELPER_CGROUP_ID:
            return OWN_CG
        if n == bpflsm.HELPER_ANCESTOR_CGROUP:
            return {2: SESSION, 3: SESSION + 1}[r[1]]
        if n == bpflsm.HELPER_UID_GID:
            return UID << 32 | UID
        if n == bpflsm.HELPER_MAP_UPDATE and self._name(r[1]) == "loads":
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(KEYS["loads"]))
            if r[4] == 1 and key in self.tables["loads"]:
                return -17 & self.M64                              # BPF_NOEXIST: ya está
            self.tables["loads"][key] = bytes(self.mem.get(r[3] + i, 0) for i in range(modguard.LOADS_VALUE))
            return 0
        if n == bpflsm.HELPER_MAP_DELETE:
            name = self._name(r[1])
            self.tables[name].pop(bytes(self.mem.get(r[2] + i, 0) for i in range(KEYS[name])))
            return 0
        return super().helper(n, r)

    def run(self, code, ctx):
        # una suma de dos registros (tipo | instrucciones << 32), que el subconjunto de la máquina no tiene
        out = bytearray(code)
        for i in range(0, len(out), 8):
            if out[i] == 0x0F:
                out[i] = 0x4F
        got = super().run(bytes(out), ctx)
        for at, key in self.__dict__.get("held", ()):
            self.tables["loads"][key] = bytes(self.mem.get(at + i, 0) for i in range(modguard.LOADS_VALUE))
        return got


def load(off=OFF, enforce=True, nonadmin=True, before=None, via="bpf", **who):
    """(lo que dice el programa, lo que queda en el registro) de una carga de un proceso de la cuenta UID. `before`: lo que
    ya había apuntado de ese proceso. `via`: el gancho que decide (VIAS)."""
    had = {struct.pack("<II", 4242, struct.unpack_from("<Q", before, 48)[0]): before} if before else {}
    tables = {"loads": dict(had), "nonadmins": {struct.pack("<I", UID): b"\1\0\0\0"} if nonadmin else {},
              "slices": {struct.pack("<I", UID): struct.pack("<Q", SESSION)},
              "state": {struct.pack("<I", 0): struct.pack("<QQQQQ", 0, 0, 0, modguard.BPF_F_ENFORCE if enforce else 0, 0)}}
    grant = VIAS[via]
    asked = modguard.bpf_program(off, 3, 4, 5, 6, FDS, 7, 8, grant=grant)
    ctx = 0x1000
    got = machine(tables, ctx, **who).run(asked, ctx)
    if grant is not None:
        assert (got, tables["loads"]) == ("allow", had), "la petición ni decide ni apunta"
        vm = machine(tables, ctx, **who)                   # otra pila: de un gancho al otro solo pasa lo que está en los mapas
        if grant["asks"]:
            vm.put(ctx, 16, 0xBAD0000 | 0xBAD0000 << 64)   # este gancho no recibe la petición, sino otra cosa, que
            vm.put(0xBAD0000 + 8, 8, 0xAAAA0000)           # leída como una petición parecería una pregunta
        got = vm.run(bpfgrant.program(off, grant, 6, FDS, 7, 8), ctx)
    written, = (v for k, v in tables["loads"].items() if v != had.get(k))
    return got, written


def machine(tables, ctx, **who):
    """La máquina con la tarea que hace la carga y lo que pide."""
    task, mm, f, inode, sb, cred, parent = (0x6000 + 0x100 * i for i in range(7))
    lead, attr = 0x7000, 0x2000
    vm = LoadVM(MAPS, tables, KEYS, 4242, task=[task])
    ino, dev, nsec, sec = struct.unpack("<QIIQ", EXE)
    for at, size, v in ((task + WHO["mm"], 8, who.get("mm", mm)), (mm + WHO["exe_file"], 8, f),
                        (f + WHO["f_inode"], 8, inode), (inode + WHO["i_ino"], 8, ino), (inode + WHO["i_sb"], 8, sb),
                        (sb + WHO["s_dev"], 4, dev), (inode + WHO["ctime_sec"], 8, sec),
                        (inode + WHO["ctime_nsec"], 4, nsec), (task + WHO["task_cred"], 8, cred),
                        (cred + WHO["cap_effective"], 8, who.get("caps", 0)), (task + WHO["real_parent"], 8, parent),
                        (parent + WHO["tgid"], 4, who.get("ppid", 1)), (task + OFF["loginuid"], 4, UID),
                        (task + WHO["group_leader"], 8, lead), (lead + WHO["start_boottime"], 8, BIRTH)):
        vm.put(at, size, v)
    vm.put(ctx, 8, modguard.BPF_PROG_LOAD)
    vm.put(ctx + 8, 8, attr)
    prog = who.get("prog", ONE + EXIT)
    vm.put(attr, 4, who.get("type_", 8))          # cgroup_skb
    vm.put(attr + 4, 4, who.get("insns", len(prog) // 8))
    vm.put(attr + 8, 8, 0xAAAA0000)
    vm.put(attr + 16, 8, 0xAAAA1000)              # la licencia, el registro del verificador, el nombre
    vm.put(attr + 48, 8, int.from_bytes(b"sd_nombre"[:8], "little"))
    for at, value in who.get("extra", {}).items():
        vm.put(attr + at, 4, value)
    vm.user = {0xAAAA0000: prog} if who.get("mapped", True) else {}
    vm.unread = {attr + at for at in who.get("unread", ())}
    return vm


class WhoLoadsAProgram(unittest.TestCase):
    """El núcleo apunta con cada carga quién la hizo: su ejecutable, sus capacidades, su padre y su cgroup."""

    def test_it_is_written_with_the_load(self):
        got, v = load(caps=1 << 35, ppid=1)
        self.assertEqual(got, "deny")                              # quien no administra: negada, como siempre
        self.assertEqual(len(v), modguard.LOADS_VALUE)
        self.assertEqual(v[modguard.L_EXE:modguard.L_EXE + 24], EXE)
        self.assertEqual(struct.unpack_from("<QQQ", v, modguard.L_CAPS), (1 << 35, 1, OWN_CG))
        n, _kt, ug, lu, cg, ti, dec = struct.unpack_from("<QQQQQQQ", v)
        self.assertEqual((n, ug & 0xFFFFFFFF, lu, cg, ti, dec), (1, UID, UID, SESSION, 8 | 2 << 32, 1))
        self.assertEqual(struct.unpack_from("<QQQQ", v, modguard.L_BIRTH), (BIRTH, 0, 1 << 8, 1))

    def test_the_same_load_again_is_counted(self):
        first = load()[1]
        got, v = load(before=first)
        self.assertEqual(got, "deny")
        self.assertEqual((v[:8], v[8:]), (struct.pack("<Q", 2), first[8:]))

    def test_a_different_one_of_the_same_process_is_told_apart(self):
        first = load()[1]
        other = struct.pack("<QII", 778, 0xfe00001, 4242) + struct.pack("<Q", 1_700_000_000)
        for name, kw in (("otra petición", {"extra": {108: 7}}), ("otro tamaño", {"insns": 40}), ("otro padre", {"ppid": 9}),
                         ("otras capacidades", {"caps": 1 << 39})):
            v = load(before=first, **kw)[1]
            self.assertEqual(struct.unpack_from("<Q", v)[0], 2, name)
            self.assertEqual(struct.unpack_from("<Q", v, modguard.L_MIXED)[0], 1, name)
            again = load(before=v)[1]                                  # y la de antes después: sigue dicho
            self.assertEqual(struct.unpack_from("<Q", again, modguard.L_MIXED)[0], 1, name)
        v = load(before=first[:modguard.L_EXE] + other + first[modguard.L_EXE + 24:])[1]
        self.assertEqual(struct.unpack_from("<Q", v, modguard.L_MIXED)[0], 1, "otro ejecutable")
        self.assertEqual(v[modguard.L_EXE:modguard.L_EXE + 24], EXE)   # se ve la última

    def test_one_decided_another_way_has_its_own_record(self):
        for via in VIAS:
            first = load(via=via)[1]
            got, v = load(before=first, enforce=False, via=via)
            self.assertEqual((got, struct.unpack_from("<Q", v)[0], struct.unpack_from("<Q", v, 48)[0]), ("allow", 1, 2), via)
            self.assertEqual(struct.unpack_from("<Q", v, modguard.L_MIXED)[0], 0, via)

    def test_each_hook_leaves_the_same_record(self):
        for name, kw in (("una pregunta", {}), ("un programa", {"insns": 40}), ("sin clase", {"type_": 64}),
                         ("sin leer la petición", {"mapped": False}), ("sin mirar quién", {"off": {**OFF, "who": None}}),
                         ("quien administra", {"nonadmin": False})):
            want = load(**kw)
            for via in ("load", "alloc"):
                self.assertEqual(load(via=via, **kw), want, (name, via))

    def form(self, **kw):
        got = {via: struct.unpack_from("<QQ", load(via=via, **kw)[1], modguard.L_KINDS) for via in VIAS}
        self.assertEqual(len(set(got.values())), 1, got)
        return got["bpf"]

    def test_a_question_is_told_by_its_form(self):
        """Una clase cualquiera, de 2 a 4 instrucciones, sin mapas y sin nada más en la petición."""
        for kind in (1, 8, 15, 18, 33, 63):
            self.assertEqual(self.form(type_=kind), (1 << kind, 1), kind)
        self.assertEqual(self.form(type_=64), (0, 0))
        for n, yes in ((0, 0), (1, 0), (2, 1), (3, 1), (4, 1), (5, 0), (40, 0)):
            self.assertEqual(self.form(prog=ONE * max(0, n - 1) + EXIT, insns=n)[1], yes, n)
        for at in (64, 68, *range(72, 152, 4)):                      # 68: el tipo de enganche, que libbpf rellena
            self.assertEqual(self.form(extra={at: 1})[1], int(at == 68), at)
        ld_map = _insn(0x18, 5, 0x11) + _insn(0)
        self.assertEqual(self.form(prog=ld_map + EXIT)[1], 0)
        self.assertEqual(self.form(prog=ONE + ld_map + EXIT)[1], 0)
        self.assertEqual(self.form(prog=ONE + _insn(0x18, 5, 0x11), insns=2)[1], 0)

    def test_what_cannot_be_read_is_not_a_question(self):
        self.assertEqual(self.form(mapped=False), (0, 0))
        for at in (8, 64, 72, 144):
            self.assertEqual(self.form(unread=(at,)), (0, 0), at)

    def test_the_questions_of_each_systemd(self):
        """La secuencia de cada versión, entera: una sola cosa, con todas sus clases apuntadas."""
        for version, via in itertools.product(ASKED, VIAS):
            asked, v = ASKED[version], None
            for n, (kind, prog, extra) in enumerate(asked, 1):
                got, v = load(before=v, type_=kind, prog=prog, extra=extra, via=via)
                self.assertEqual((got, struct.unpack_from("<Q", v)[0]), ("deny", n), (version, via))
            kinds = sum({1 << kind for kind, _p, _e in asked})
            self.assertEqual(struct.unpack_from("<QQQ", v, modguard.L_MIXED), (0, kinds, 1), (version, via))

    def test_a_load_among_questions_is_the_one_seen(self):
        """Lo que no es una pregunta se dice, y es lo que queda a la vista, antes o después de ellas."""
        for via, kw in itertools.product(VIAS, ({"type_": 2, "insns": 40}, {"type_": 18, "extra": {120: 9}}, {"insns": 1})):
            first = load(via=via)[1]
            seen = (kw.get("type_", 8), kw.get("insns", 2))
            after = load(before=first, via=via, **kw)[1]
            before = load(before=load(via=via, **kw)[1], via=via)[1]
            for name, v in (("después", after), ("antes", before), ("entre dos", load(before=after, via=via)[1])):
                self.assertEqual(struct.unpack_from("<Q", v, modguard.L_MIXED)[0], 1, (name, via, kw))
                self.assertEqual(struct.unpack_from("<Q", v, modguard.L_FORM)[0], 0, (name, via, kw))
                self.assertEqual(struct.unpack_from("<II", v, 40), seen, (name, via, kw))

    def test_what_could_not_be_read_whole_leaves_no_cgroup(self):
        got, v = load(mm=0)
        self.assertEqual(got, "deny")
        self.assertEqual(struct.unpack_from("<Q", v, modguard.L_CG)[0], 0)

    def test_without_those_fields_the_load_is_judged_the_same(self):
        got, v = load(off={**OFF, "who": None})
        self.assertEqual(got, "deny")
        self.assertEqual(v[modguard.L_EXE:], b"\0" * (modguard.LOADS_VALUE - modguard.L_EXE))
        self.assertEqual(struct.unpack_from("<Q", v, 48)[0], 1)

    def test_only_who_is_known_not_to_administer_is_refused(self):
        self.assertEqual(load(nonadmin=False)[0], "allow")
        self.assertEqual(load(enforce=False)[0], "allow")

    def test_the_fields_come_from_btf_all_or_none(self):
        class Btf:
            def __init__(self, missing=()):
                self.missing = missing

            def member(self, struct_, name):
                return None if name in self.missing else 8

            def size(self, name):
                return None if name in self.missing else 152
        self.assertEqual(set(modguard._who_fields(Btf())), set(WHO))
        for name in ("cap_effective", "real_parent", "exe_file", "group_leader", "bpf_attr"):
            self.assertIsNone(modguard._who_fields(Btf((name,))), name)

    def test_a_kernel_that_does_not_accept_them_loads_without_them(self):
        mg, tried = self.loaded(refused=1)
        self.assertTrue(mg.bpf_loads)
        self.assertIsNone(mg.off["who"])
        self.assertIn("no", mg.who_why)                              # y se dice (arx doctor)
        self.assertEqual(tried.count(b"arx_mod_bpf"), 2)

    def test_a_kernel_without_the_fields_says_so(self):
        mg, tried = self.loaded(refused=0, who=None)
        self.assertTrue(mg.bpf_loads)
        self.assertIn("BTF", mg.who_why)
        self.assertEqual(tried.count(b"arx_mod_bpf"), 1)
        self.assertIsNone(self.loaded(refused=0)[0].who_why)
        for via in VIAS:                                              # y si ni así lo acepta, no hay nada más que quitarle
            mg, _tried = self.loaded(refused=1, who=None, via=via)
            self.assertIn("BTF", mg.who_why)
            self.assertEqual((mg.grant, mg.bpf_loads), (None, via != "bpf"))

    def test_with_the_other_hook_it_is_that_one_that_tells_who(self):
        for via in ("load", "alloc"):
            for refused, tries, who in ((0, 1, True), (1, 2, False)):
                mg, tried = self.loaded(refused, via=via)
                self.assertIsNotNone(mg.grant)
                self.assertEqual((tried.count(b"arx_mod_grant"), tried.count(b"arx_mod_bpf")), (tries, 1), via)
                self.assertEqual((bool(mg.off["who"]), mg.who_why is None), (who, who), via)
            mg, tried = self.loaded(refused=2, via=via)              # ni así: decide el de la petición, con todo
            self.assertIsNone(mg.grant)
            self.assertTrue(mg.bpf_loads)
            self.assertEqual((bool(mg.off["who"]), mg.who_why, tried.count(b"arx_mod_bpf")), (True, None, 1), via)

    def loaded(self, refused, via="bpf", **o):
        """`refused`: las veces que el núcleo no acepta el programa que apunta las cargas."""
        records = b"arx_mod_grant" if VIAS[via] else b"arx_mod_bpf"
        tried = []

        def prog_load(code, hook, name, **_kw):
            tried.append(name)
            if name == records and tried.count(name) <= refused:
                raise bpflsm.BpfError(13, "no")
            return 40 + len(tried), ""
        off = {**OFF, **o, "hooks": {"read": 1, "load": 2, "bpf": 3}, "arg": {**OFF["arg"], "read": 1, "load": 0}}
        with mock.patch.object(modguard, "offsets", lambda btf: dict(off)), \
                mock.patch.object(modguard.b, "BTF", mock.Mock()), \
                mock.patch.object(modguard.b, "map_create", mock.Mock(side_effect=range(20, 40))), \
                mock.patch.object(modguard.os, "close"), \
                mock.patch.object(modguard.b, "attach", lambda fd: 90), \
                mock.patch.object(bpfgrant, "offsets", lambda btf: VIAS[via] and {**VIAS[via], "btf_id": 9}), \
                mock.patch.object(modguard.b, "prog_load", prog_load):
            return modguard.ModGuard(maps=mock.Mock(fds_dict=lambda: FDS), btf_path=os.devnull), tried


class TheSessionManager(unittest.TestCase):
    """`systemd --user` es el programa de systemd lanzado por el PID 1 en la unidad de esa cuenta, sin capacidades."""
    UNIT = f"user.slice/user-{UID}.slice/user@{UID}.service"

    def setUp(self):
        self.cgroups = {f"{self.UNIT}/init.scope": 71, self.UNIT: 72, f"{self.UNIT}/app.slice/x.service": 73,
                        f"user.slice/user-{UID}.slice/session-4.scope": 74,
                        "user.slice/user-1004.slice/user@1004.service/init.scope": 75}
        self.trusted = {"/usr/lib/systemd/systemd", "/usr/lib/systemd/systemd-executor"}
        for p in (mock.patch.object(modguard.b, "cgroup_id", lambda p, *a: self.cgroups.get(p)),
                  mock.patch.object(procid, "trusted_file", lambda p, *a: p if p in self.trusted else None),
                  mock.patch.object(kshield, "exe_key_of",
                                    lambda p, *a: EXE if p == "/usr/lib/systemd/systemd" else b"x" * 24)):
            p.start()
            self.addCleanup(p.stop)

    def manager(self, uid=UID, loginuid=UID, caps=0, ppid=1, cg=71, exe=EXE):
        return modguard.session_manager(uid, loginuid, caps, ppid, cg, exe)

    def test_it_is_recognised_in_its_unit(self):
        self.assertEqual(self.manager(), "/usr/lib/systemd/systemd")
        self.assertEqual(self.manager(cg=72), "/usr/lib/systemd/systemd")
        self.assertEqual(self.manager(caps=1 << 35), "/usr/lib/systemd/systemd")     # cap_wake_alarm no carga nada

    def test_only_the_manager_itself(self):
        """Lo que el gestor lanza (systemd-executor) no es el gestor."""
        self.assertEqual({os.path.basename(p) for p in modguard.SESSION_MANAGERS}, {"systemd"})

    def test_each_condition_counts(self):
        for name, kw in (("otro ejecutable", {"exe": b"y" * 24}), ("lanzado por otro", {"ppid": 900}),
                         ("un servicio suyo", {"cg": 73}), ("una sesión de consola", {"cg": 74}),
                         ("la unidad de otra cuenta", {"cg": 75}), ("sin cgroup", {"cg": 0}),
                         ("otra sesión", {"loginuid": 1004}), ("sin sesión", {"loginuid": 0xFFFFFFFF}),
                         ("con cap_bpf", {"caps": 1 << 39}), ("con cap_sys_admin", {"caps": 1 << 21}),
                         ("con cap_perfmon", {"caps": 1 << 38}), ("con cap_net_admin", {"caps": 1 << 12})):
            self.assertIsNone(self.manager(**kw), name)
        self.trusted.clear()
        self.assertIsNone(self.manager(), "un fichero que no es de fiar")

    def test_a_cgroup_that_is_not_there_matches_nothing(self):
        self.cgroups.clear()
        self.assertIsNone(self.manager(cg=0))
        self.assertIsNone(self.manager(cg=71))

    def drain(self, **who):
        _got, v = load(**who)
        mg = modguard.ModGuard.__new__(modguard.ModGuard)
        mg.loads_fd, mg.seq_fd, mg.requests_on = 7, None, False
        store = {struct.pack("<II", 4242, struct.unpack_from("<Q", v, 48)[0]): v}
        with mock.patch.object(modguard.b, "map_items", lambda fd, ks, vs, limit=0: dict(store)), \
                mock.patch.object(modguard.b, "map_take", lambda fd, k, vs: store.pop(k)):
            out = mg.loads()
        self.assertEqual(store, {})
        return out

    def test_the_record_says_so(self):
        self.cgroups[f"{self.UNIT}/init.scope"] = OWN_CG
        got = self.drain()[0]
        self.assertEqual((got["manager"], got["birth"]), ("/usr/lib/systemd/systemd", BIRTH))
        self.assertNotIn("manager", self.drain(ppid=50)[0])
        self.assertEqual(self.drain(ppid=50)[0]["decision"], "denied")

    def test_only_what_the_manager_asks(self):
        """La pregunta es un programa de unas instrucciones y nada más, y se niega: otra cosa no es la pregunta."""
        self.cgroups[f"{self.UNIT}/init.scope"] = OWN_CG
        for name, kw in (("un programa de verdad", {"insns": 40}), ("vacío", {"insns": 1}), ("con un mapa", {"extra": {120: 9}}),
                         ("observada", {"enforce": False}), ("sin comprobar", {"nonadmin": False}),
                         ("con otras cargas", {"before": load(insns=40)[1]}),
                         ("con otra pregunta, de otro padre", {"before": load(ppid=9)[1]}),
                         ("con otra pregunta, con otras capacidades", {"before": load(caps=1 << 39)[1]})):
            got = self.drain(**kw)[0]
            self.assertNotIn("manager", got, name)
            self.assertNotIn("kinds", got, name)
        for version, via in itertools.product(ASKED, VIAS):
            asked, v = ASKED[version], None
            for kind, prog, extra in asked[:-1]:
                v = load(before=v, type_=kind, prog=prog, extra=extra, via=via)[1]
            kind, prog, extra = asked[-1]
            got = self.drain(before=v, type_=kind, prog=prog, extra=extra, via=via)[0]
            self.assertEqual((got["manager"], got["n"]), ("/usr/lib/systemd/systemd", len(asked)), version)
            self.assertEqual(got["kinds"], sorted({k for k, _p, _e in asked}), version)
            self.assertLessEqual(set(got["kinds"]), set(modguard.PROBE_TYPES), version)
        for dec in (0, 2, 3, 4, 5, 9):
            v = bytearray(load()[1])
            struct.pack_into("<Q", v, 48, dec)
            mg = modguard.ModGuard.__new__(modguard.ModGuard)
            mg.loads_fd, mg.requests_on = 7, False
            with mock.patch.object(modguard.b, "map_items", lambda fd, ks, vs, limit=0: {struct.pack("<II", 1, dec): bytes(v)}), \
                    mock.patch.object(modguard.b, "map_take", lambda fd, k, vs: bytes(v)):
                self.assertNotIn("manager", mg.loads()[0], dec)


class WhatIsSaidOfIt(unittest.TestCase):
    EV = {"action": "kernel_code", "kind": "bpf_load", "decision": "denied", "class": "nonadmin", "pid": 9, "uid": UID,
          "loginuid": UID, "comm": "systemd", "prog_type": 8, "insns": 2, "n": 1, "user": "ana"}

    def setUp(self):
        p = mock.patch.object(kcover, "inspect_bpf_soon")
        p.start()
        self.addCleanup(p.stop)

    def said(self, state, main=None, stat=(1, 700), **e):
        with mock.patch.object(procid, "package_state", lambda path: state), \
                mock.patch.object(selfprotect, "_stat", lambda pid: stat), \
                mock.patch.object(modguard.os, "sysconf", lambda name: 100), \
                mock.patch.object(selfprotect, "_systemd_main",
                                  lambda unit: main if unit == f"user@{UID}.service" else None):
            return modguard.findings([{**self.EV, "birth": BIRTH, "born": True, **e}])

    def test_nothing_of_the_session_manager(self):
        for state in ("intact", None):
            self.assertEqual(self.said(state, manager="/usr/lib/systemd/systemd"), [], state)

    def test_a_class_not_seen_before_is_said_without_alarm(self):
        """Una vez por clase y por versión de systemd (la clave del aviso), y nunca como un ataque."""
        from arx.modules import pkgdb, provenance
        m = {"manager": "/usr/lib/systemd/systemd", "n": 5}
        with mock.patch.object(provenance, "package_of", lambda p: "systemd" if p == m["manager"] else None), \
                mock.patch.object(pkgdb, "version_of", lambda p: {"systemd": "259.1-1"}.get(p)):
            got = self.said("intact", **m, kinds=[1, 8, 18, 9, 40])
            self.assertEqual([(f["sev"], f["kind"], f["fp_key"]) for f in got],
                             [("info", "bpf_load", "bpf_load|asked|cgroup_sock|259.1-1"),
                              ("info", "bpf_load", "bpf_load|asked|40|259.1-1")])
            self.assertIn("cgroup_sock", got[0]["detail"])
            self.assertIn("ana", got[0]["detail"])
            self.assertIn("259.1-1", got[0]["why"])
            self.assertEqual(self.said("intact", **m, kinds=[1, 8, 18]), [])
            self.assertEqual([f["sev"] for f in self.said("modified", **m, kinds=[8, 9])], ["crit"])
            self.assertEqual([f["sev"] for f in self.said("intact", **m, kinds=[8, 9], many=True)], ["crit"])
            self.assertEqual([f["sev"] for f in self.said("intact", **{**m, "born": False}, kinds=[8, 9])], ["crit"])
        with mock.patch.object(provenance, "package_of", mock.Mock(side_effect=pkgdb.NoAnswer("ocupado"))):
            self.assertEqual([f["fp_key"] for f in self.said("intact", **m, kinds=[9])], ["bpf_load|asked|cgroup_sock|?"])

    def test_it_has_to_be_the_one_systemd_started(self):
        """El padre de ahora no basta: lo dice el linaje del núcleo (`born`) o, si no lo sabe, systemd por su unidad."""
        m = {"manager": "/usr/lib/systemd/systemd", "born": False}
        self.assertEqual(self.said("intact", main=9, **m), [])
        for name, kw in (("otro es el principal", {"main": 10}), ("no contesta", {"main": None}),
                         ("otro proceso con su pid", {"main": 9, "stat": (1, 900)}),
                         ("ya no está", {"main": 9, "stat": None}), ("sin nacimiento", {"main": 9, "birth": None})):
            self.assertEqual([f["sev"] for f in self.said("intact", **{**m, **kw})], ["crit"], name)

    def test_only_what_was_refused(self):
        got = self.said("intact", manager="/usr/lib/systemd/systemd", decision="observed")
        self.assertEqual([f["sev"] for f in got], ["high"])

    def test_the_gate_asks_the_lineage(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lin = mock.Mock(born_of_init=lambda pid, birth: True if (pid, birth) == (9, BIRTH) else None)
        loads = [{"manager": "x", "pid": 9, "birth": BIRTH}, {"manager": "x", "pid": 9, "birth": 5}, {"pid": 9}]
        k._own_managers(loads)
        self.assertEqual([a.get("born") for a in loads], [True, False, None])
        k.lin = None
        k._own_managers(loads)
        self.assertFalse(loads[0]["born"])

    def test_one_that_is_not_as_its_package_left_it_is_told(self):
        for state in ("modified", "foreign"):
            got = self.said(state, manager="/usr/lib/systemd/systemd")
            self.assertEqual([(f["kind"], f["sev"]) for f in got], [("bpf_load", "crit")], state)

    def test_anyone_else_is_told_whatever_its_name(self):
        self.assertEqual([(f["kind"], f["sev"]) for f in self.said("intact")], [("bpf_load", "crit")])

    def test_the_gate_counts_them(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._count_session_probes([{"manager": "/usr/lib/systemd/systemd", "n": 3}, {"n": 5}])
        k._count_session_probes([{"manager": "/usr/lib/systemd/systemd", "n": 1}])
        self.assertEqual(k.session_probes, 4)

    def test_one_that_asks_too_much_is_told(self):
        """Hasta PROBES_MAX por hora de un mismo proceso se cuentan; lo que pase de ahí se dice."""
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        clock = [1000.0]

        def ask(n, pid=9, birth=1):
            a = {"manager": "/usr/lib/systemd/systemd", "pid": pid, "birth": birth, "n": n}
            k._count_session_probes([a])
            return a.get("many", False)
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            self.assertEqual([ask(4) for _ in range(9)], [False] * 8 + [True])       # 32, y la que pasa
            self.assertEqual(k.session_probes, 32)
            self.assertEqual((ask(4, pid=10), ask(4, birth=2)), (False, False))      # otro proceso, otra cuenta
            clock[0] += modguard.PROBES_WINDOW_S - 1
            self.assertTrue(ask(1))
            clock[0] += 1
            self.assertFalse(ask(4))                                                 # systemd se relanza al actualizarse
            self.assertTrue(ask(40, pid=11))
            for pid in range(100, 600):
                ask(1, pid=pid)
            self.assertLessEqual(len(k._probes), 256)
        self.assertEqual([f["sev"] for f in self.said("intact", manager="/usr/lib/systemd/systemd", many=True)], ["crit"])

    def test_the_name_of_systemd_executor_opens_no_session(self):
        # la abre si systemd dice que es el de esa unidad (kcover._opened_by_pid1), no por llamarse así
        self.assertNotIn("systemd-executor", kcover.PAM_PROGRAMS)


class _Devices(unittest.TestCase):
    """La cuenta de `arx remote`, con un equipo activo y otro desactivado."""
    FP, OTHER = "SHA256:" + "a" * 43, "SHA256:" + "b" * 43

    def setUp(self):
        d = tempfile.mkdtemp()
        import shutil
        self.addCleanup(shutil.rmtree, d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"), "ARX_CONFIG_DIR": os.path.join(d, "c")})
        env.start()
        self.addCleanup(env.stop)
        self.home = os.path.join(d, "remote")
        self.keys = os.path.join(self.home, ".ssh", "authorized_keys")
        os.makedirs(os.path.dirname(self.keys))
        self.reg = {"devices": {
            "d1": {"id": "d1", "name": "portatil", "fp": self.FP, "key": "ssh-ed25519 AAAA", "added": 1},
            "d2": {"id": "d2", "name": "viejo", "fp": self.OTHER, "key": "ssh-ed25519 BBBB", "added": 1,
                   "disabled": True}}}
        self.answer, self.governed = {"same": True}, True
        self.asked = []

        def ask(req, timeout=0):
            self.asked.append(req)
            return self.answer
        from arx import accounts
        pw = mock.Mock(pw_dir=self.home, pw_uid=999)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for p in (mock.patch.object(remote, "HOME", self.home), mock.patch.object(remote, "AUTH_KEYS", self.keys),
                  mock.patch.object(remote, "render_keys", lambda reg, arx: json.dumps(reg, sort_keys=True)),
                  mock.patch.object(remote, "_arx_path", lambda: "/usr/bin/arx"),
                  mock.patch.object(selfprotect, "ask_gate", ask),
                  mock.patch.object(accounts, "governed", lambda: self.governed),
                  mock.patch("pwd.getpwnam", lambda u: pw)):
            stack.enter_context(p)
        self.write()

    def write(self, text=None):
        text = json.dumps(self.reg, sort_keys=True) if text is None else text
        with open(self.keys, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.makedirs(os.path.dirname(remote._registry_path()), exist_ok=True)
        with open(remote._registry_path(), "w", encoding="utf-8", newline="\n") as f:
            json.dump(self.reg, f)


class TheKeysOfTheEnrolledDevices(_Devices):
    """La cuenta de `arx remote` la llevan las llaves de los equipos dados de alta: entrar con una es lo suyo."""

    def test_the_active_ones(self):
        self.assertEqual(remote.vouched_keys(), {self.FP: "portatil"})
        self.assertEqual((self.asked[0]["op"], self.asked[0]["file"]), ("base", "remote"))

    def test_the_list_has_to_be_the_one_the_gate_knows(self):
        self.answer = {"same": False}
        self.assertEqual(remote.vouched_keys(), {})
        self.answer = None                                     # el gate no contesta: con cuentas, ninguna
        self.assertEqual(remote.vouched_keys(), {})
        self.governed = False
        self.assertEqual(remote.vouched_keys(), {self.FP: "portatil"})

    def test_the_file_has_to_be_the_one_of_that_list(self):
        with open(self.keys, "a", encoding="utf-8", newline="\n") as f:
            f.write("\nssh-ed25519 CCCC\n")
        self.assertEqual(remote.vouched_keys(), {})
        os.remove(self.keys)
        self.assertEqual(remote.vouched_keys(), {})

    def test_they_are_known_identities_of_that_account(self):
        self.assertEqual(integrity.ssh_identities("arx-admin", {}), ({self.FP}, set()))
        with mock.patch.object(remote, "AUTH_KEYS", "/otro/authorized_keys"):
            self.assertEqual(integrity.ssh_identities("arx-admin", {}), (set(), set()))
        # lo que haya sellado de ese fichero no cuenta: solo la lista de los equipos
        sealed = {self.keys: {"g": "authorized_keys_users"}}
        with mock.patch.object(integrity, "_ssh_entries", lambda s: {("SHA256:otra", False)}), \
                mock.patch.object(integrity, "state", lambda path, g: {}):
            self.assertEqual(integrity.ssh_identities("arx-admin", sealed), ({self.FP}, set()))
            with mock.patch.object(remote, "AUTH_KEYS", "/otro/authorized_keys"):
                self.assertEqual(integrity.ssh_identities("arx-admin", sealed), ({"SHA256:otra"}, set()))

    def test_the_login_says_which_device(self):
        access = {"method": "publickey", "fingerprint": self.FP}
        self.assertEqual(guard._remote_device("arx-admin", access), ("d1", "portatil"))
        self.assertIsNone(guard._remote_device("arx-admin", {"method": "publickey", "fingerprint": self.OTHER}))
        self.assertIsNone(guard._remote_device("arx-admin", None))
        with mock.patch.object(remote, "HOME", "/otra"):
            self.assertIsNone(guard._remote_device("arx-admin", access))
        f = sensors.known_login_finding("arx-admin@10.0.0.7", access, None, device="portatil")
        self.assertEqual((f["sev"], f["kind"]), ("low", "login_known"))
        self.assertIn("portatil", f["detail"])
        self.assertIn("arx remote", f["why"])
        plain = sensors.known_login_finding("ana@10.0.0.7", access, None)
        self.assertNotIn("arx remote", plain["detail"] + plain["why"])
        self.assertIsNone(guard._remote_device("arx-admin", {**access, "cert": {"id": "x"}}))


class FromWhichNetwork(_Devices):
    """Un equipo dado de alta que entra por primera vez desde una red: se dice por los canales, una vez."""
    BASE = {"sets": {"login_users": {}}}

    def setUp(self):
        super().setUp()
        from arx import notify
        self.reg["devices"]["d3"] = {"id": "d3", "name": "fijo", "fp": "SHA256:" + "c" * 43, "key": "x", "added": 1}
        self.write()
        self.sent, self.result, self.channels, self.quiet, self.muted = [], {"webhook": "ok"}, ["webhook"], False, False
        del remote._arrivals[:]
        self.addCleanup(remote._arrivals.clear)
        for p in (mock.patch.object(notify, "send", lambda text, *a, **k: self.sent.append(text) or self.result),
                  mock.patch.object(notify, "channels", lambda cfg=None: self.channels),
                  mock.patch.object(notify, "in_quiet_hours", lambda cfg=None: self.quiet),
                  mock.patch.object(notify, "muted", lambda: self.muted),
                  mock.patch.object(guard.response, "load_findings", lambda: {}),
                  mock.patch.object(sensors, "login_session", lambda user, origin: None)):
            p.start()
            self.addCleanup(p.stop)

    def login(self, ip, fp=None, method="publickey"):
        access = {"user": "arx-admin", "origin": ip, "port": 1, "method": method, "key_type": "ED25519",
                  "fingerprint": fp or self.FP, "cert": None}
        return sensors.login_finding(f"arx-admin@{ip}", access)

    def sweep(self, *logins, base=None):
        out = guard._new_logins_only(list(logins), base or self.BASE)
        remote.tell_new_networks({})
        return out

    def test_once_for_each_network(self):
        (f,) = self.sweep(self.login("198.51.100.7"))
        self.assertEqual((f["kind"], f["sev"]), ("login_known", "low"))     # el hallazgo no puntúa: el aviso va aparte
        self.assertEqual(len(self.sent), 1)
        for part in ("portatil", "d1", "198.51.100.0/24", "198.51.100.7", "sudo arx remote remove d1"):
            self.assertIn(part, self.sent[0])
        self.sweep(self.login("198.51.100.7"), self.login("198.51.100.200"))
        self.assertEqual(len(self.sent), 1)
        self.sweep(self.login("203.0.113.9"))
        self.assertEqual(len(self.sent), 2)
        self.sweep()
        self.assertEqual(len(self.sent), 2)

    def test_each_device_has_its_own(self):
        fijo = self.reg["devices"]["d3"]["fp"]
        self.sweep(self.login("198.51.100.7"), self.login("198.51.100.7", fijo))   # los dos, desde la misma dirección
        self.assertEqual(len(self.sent), 1)
        self.assertIn("remove d1", self.sent[0])
        self.assertIn("remove d3", self.sent[0])

    def test_only_enrolled_devices(self):
        self.sweep(self.login("198.51.100.7", self.OTHER))                    # desactivado
        self.sweep(self.login("198.51.100.7", method="password"))
        self.sweep(self.login("198.51.100.7"), base={"sets": {"login_users": {"arx-admin@198.51.100.7": {}}}})
        self.assertEqual(self.sent, [])                                       # y un origen aceptado no es nuevo

    def test_a_session_seen_before_its_line_in_the_log(self):
        """Entró entre la lectura del registro y la de las sesiones: se mira qué apuntó sshd de ella."""
        line = "Accepted {} for {} from {} port 5 ssh2{}"
        key = line.format("publickey", "arx-admin", "198.51.100.7", ": ED25519 " + self.FP)
        unit = {"_EXE": "/usr/sbin/sshd", "_COMM": "sshd", "_UID": "0", "_SYSTEMD_UNIT": "ssh.service"}
        password = line.format("password", "arx-admin", "198.51.100.7", "")
        for entries, kind in (([{**unit, "MESSAGE": key}], "login_known"),
                              ([{**unit, "MESSAGE": key}, {**unit, "MESSAGE": password}], "login_users"),
                              ([{**unit, "MESSAGE": key, "_UID": "1000"}], "login_users"),
                              ([{**unit, "MESSAGE": key.replace("198.51.100.7", "198.51.100.8")}], "login_users"),
                              ([{**unit, "MESSAGE": key.replace("arx-admin", "ana")}], "login_users"), ([], "login_users")):
            text = "\n".join(json.dumps(e) for e in entries)
            with mock.patch.object(sensors.runcmd, "tool", lambda name: "/usr/bin/" + name), \
                    mock.patch.object(sensors, "JOURNAL_SOCKET", os.devnull), \
                    mock.patch.object(sensors, "sshd_exes_filter", lambda: {"/usr/sbin/sshd"}), \
                    mock.patch.dict(sensors._VOUCHED, clear=True), mock.patch.dict(sensors._just, at=None), \
                    mock.patch.object(sensors.recon, "_run", return_value=text) as asked:
                (f,) = self.sweep(sensors.login_finding("arx-admin@198.51.100.7"))
                self.assertEqual((f["kind"], asked.call_count), (kind, 1), entries)
                if kind == "login_known":
                    self.assertTrue(f["target"]["access"]["vouched"])
                asked.reset_mock()                                             # con lo del registro, no se pregunta
                self.sweep(self.login("198.51.100.7"), sensors.login_finding("arx-admin@198.51.100.7"))
                asked.return_value = None                                      # no contesta: como siempre
                self.assertEqual(asked.call_count, 0)
                sensors._just["at"] = None
                (f,) = self.sweep(sensors.login_finding("arx-admin@198.51.100.7"))
                self.assertEqual(f["sev"], "high")
        for tool, sock in ((None, os.devnull), ("/usr/bin/journalctl", "/no/esta")):
            with mock.patch.object(sensors.runcmd, "tool", lambda name: tool), mock.patch.object(sensors, "JOURNAL_SOCKET", sock), \
                    mock.patch.object(sensors.recon, "_run") as asked:
                self.assertEqual(sensors.accesses_now("arx-admin@198.51.100.7"), [])
            asked.assert_not_called()

    def test_the_sessions_of_a_sweep_ask_once(self):
        line = "Accepted password for {} from 198.51.100.7 port 5 ssh2"
        text = "\n".join(json.dumps({"_EXE": "/usr/sbin/sshd", "_COMM": "sshd", "_UID": "0", "_SYSTEMD_UNIT": "ssh.service",
                                     "MESSAGE": line.format(who)}) for who in ("ana", "luis"))
        clock = {"t": 50.0}
        with mock.patch.object(sensors.runcmd, "tool", lambda name: "/usr/bin/" + name), \
                mock.patch.object(sensors, "JOURNAL_SOCKET", os.devnull), \
                mock.patch.object(sensors, "sshd_exes_filter", lambda: {"/usr/sbin/sshd"}), \
                mock.patch.dict(sensors._VOUCHED, clear=True), mock.patch.dict(sensors._just, at=None), \
                mock.patch.object(sensors.time, "monotonic", lambda: clock["t"]), \
                mock.patch.object(sensors.recon, "_run", return_value=text) as asked:
            for who, n in (("ana", 1), ("luis", 1), ("eva", 0)):
                got = sensors.accesses_now(f"{who}@198.51.100.7")
                self.assertEqual([(a["user"], a["vouched"]) for a in got], [(who, True)] * n)
                for a in got:
                    a["vouched"] = False                                       # lo suyo no toca lo de las demás
            self.assertTrue(sensors.accesses_now("ana@198.51.100.7")[0]["vouched"])
            self.assertEqual(asked.call_count, 1)
            for t, calls in ((50.9, 1), (51.0, 2), (52.1, 3), (10.0, 4)):      # en el barrido siguiente, otra vez
                clock["t"] = t
                sensors.accesses_now("ana@198.51.100.7")
                self.assertEqual(asked.call_count, calls, t)

    def test_until_it_is_delivered(self):
        self.result = {"webhook": "error: no"}
        self.sweep(self.login("198.51.100.7"))
        self.sweep()
        self.assertEqual(len(self.sent), 2)
        self.result = {"webhook": "ok", "telegram": "error: no"}
        self.sweep()
        self.sweep()
        self.assertEqual(len(self.sent), 3)

    def test_in_quiet_hours_it_waits(self):
        for name in ("quiet", "muted"):
            setattr(self, name, True)
            n = len(self.sent)
            self.sweep(self.login("198.51.100.7" if name == "quiet" else "203.0.113.7"))
            self.assertEqual(len(self.sent), n, name)
            setattr(self, name, False)
            self.sweep()
            self.assertEqual(len(self.sent), n + 1, name)

    def test_without_channels_nothing_waits(self):
        self.channels = []
        self.sweep(self.login("198.51.100.7"))
        self.channels = ["webhook"]
        self.sweep()
        self.assertEqual(self.sent, [])

    def test_the_network_of_an_address(self):
        for ip, net in (("198.51.100.7", "198.51.100.0/24"), ("2001:db8:1:2::3", "2001:db8:1::/48"),
                        ("::ffff:198.51.100.7", "198.51.100.0/24"), ("fe80::1%eth0", "fe80::/48"), ("nada", None)):
            self.assertEqual(remote.origin_net(ip), net, ip)

    def test_what_is_remembered(self):
        with mock.patch.object(remote, "NETS_MAX", 2):
            for i, ip in enumerate(("198.51.100.7", "203.0.113.7", "192.0.2.7")):
                with mock.patch.object(remote.time, "time", lambda i=i: 1000.0 + i):
                    self.sweep(self.login(ip))
        from arx import config
        path = config.state_dir() / remote.ORIGINS
        kept = config.read_json(path, {})["devices"]["d1"]
        self.assertEqual(sorted(kept), ["192.0.2.0/24", "203.0.113.0/24"])
        del self.reg["devices"]["d1"]                                          # retirado: se olvida
        self.write()
        self.sweep(self.login("192.0.2.7", self.reg["devices"]["d3"]["fp"]))
        self.assertEqual(set(config.read_json(path, {})["devices"]), {"d3"})
        for text in ("[]", '{"devices": 3}', '{"devices": {"d3": 1}}', "no"):
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            self.sweep()

    def test_if_it_cannot_be_written_it_is_kept_for_later(self):
        from arx import config
        with mock.patch.object(config, "write_json", mock.Mock(side_effect=OSError)):
            guard._new_logins_only([self.login("198.51.100.7")], self.BASE)
            with self.assertRaises(OSError):
                remote.tell_new_networks({})
        self.assertEqual(self.sent, [])
        self.sweep()
        self.assertEqual(len(self.sent), 1)


if __name__ == "__main__":
    unittest.main()

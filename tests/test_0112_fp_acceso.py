"""0.1.2 · lo que systemd hace al abrir la primera sesión de una cuenta se reconoce por lo que es.

Las cargas de BPF se deciden y se apuntan en el gancho al que el núcleo llega con la carga ya concedida (bpfgrant); y el
loginuid que pone el systemd-executor de PID 1, por lo que systemd dice de ese proceso.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpfgrant, bpflsm, kbrake, kcover, kexec, kguard, modguard, privwatch, procid, selfprotect, sensors  # noqa: E402
from test_0112_gaterelay import ByteVM  # noqa: E402

NAMES = ("ids", "procs", "denied", "state", "loads", "seq", "asked", "marked", "nonadmins", "admins", "sessions", "slices",
         "win")
FD = {n: 20 + i for i, n in enumerate(NAMES)}
KEYS = {"ids": 8, "procs": 16, "denied": 4, "state": 4, "loads": 8, "seq": 4, "asked": 8, "marked": 4, "nonadmins": 4,
        "admins": 4, "sessions": 8, "slices": 4, "win": 8}
VALUES = {"loads": modguard.LOADS_VALUE}
OFF = {"arg": {"bpf": 0, "attr": 1}, "loginuid": 64, "sessionid": 68, "group_leader": 72, "start": 16}
MAPS = {n: FD[n] for n in ("marked", "nonadmins", "admins", "sessions", "slices")}
ADMIN, BOB = 1000, 1001
CTX, ATTR, TASK, LEADER = 0x1000, 0x2000, 0x3000, 0x4000
TICKS = 4321             # cuándo empezó el líder del proceso que corre
CGROUP_SKB, KPROBE = 8, 2
NOW, SESSION = 1000, 7   # el reloj del núcleo y la sesión de auditoría de quien corre


def state(window=0, enforce=1, flags=modguard.BPF_F_ENFORCE):
    """Lo que ModGuard.set deja en el mapa de estado."""
    return {struct.pack("<I", 0): struct.pack("<QQQQQ", window, enforce, 5, flags, 0)}


class Machine(ByteVM):
    """ByteVM con las instrucciones y las ayudas que además usa la rama de las cargas."""
    M64 = ByteVM.M64

    def __init__(self, tables, pid, loginuid, cgroup=77, session=SESSION):
        super().__init__(FD, tables, KEYS, pid)
        self.cgroup = cgroup
        self.found = []                          # lo que se encontró en un mapa, que se cambia en su sitio
        self.put(TASK + OFF["loginuid"], 4, loginuid)
        self.put(TASK + OFF["sessionid"], 4, session)
        self.put(TASK + OFF["group_leader"], 8, LEADER)
        self.put(LEADER + OFF["start"], 8, TICKS * bpflsm.NSEC_PER_TICK)

    def run(self, code, ctx):
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(5000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if op == 0x67:
                r[dst] = (r[dst] << imm) & self.M64
            elif op == 0x0F:
                r[dst] = (r[dst] + r[src]) & self.M64
            elif op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = imm & self.M64
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & self.M64
            elif op == 0x57:
                r[dst] &= imm & self.M64
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x37:
                r[dst] //= imm
            elif op in (0x79, 0x61):
                r[dst] = self.get(r[src] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
            elif op in (0x7A, 0x62):
                self.put(r[dst] + off, 8 if op == 0x7A else 4, imm & self.M64)
            elif op == 0xDB:
                self.put(r[dst] + off, 8, self.get(r[dst] + off, 8) + r[src])
            elif op == 0x18:
                r[dst] = ("map", imm)
                pc += 1
            elif op in (0x15, 0x55):
                pc += off if (r[dst] == (imm & self.M64)) == (op == 0x15) else 0
            elif op in (0x1D, 0x5D):
                pc += off if (r[dst] == r[src]) == (op == 0x1D) else 0
            elif op == 0x2D:
                pc += off if r[dst] > r[src] else 0
            elif op == 0x05:
                pc += off
            elif op == 0x85:
                r[0] = self.helper(imm, r)
                r[1:6] = [0xDEAD] * 5            # el núcleo no conserva r1-r5
            elif op == 0x95:
                for name, key, at, size in self.found:
                    self.tables[name][key] = bytes(self.mem.get(at + i, 0) for i in range(size))
                v = r[0] - (1 << 64) if r[0] >= 1 << 63 else r[0]
                return {0: "allow", -bpflsm.EPERM: "deny", -modguard.ENOENT: "gone"}[v]
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")

    def helper(self, n, r):
        if n == bpflsm.HELPER_CURRENT_TASK_BTF:
            return TASK
        if n == bpflsm.HELPER_ANCESTOR_CGROUP:
            return self.cgroup
        if n == bpflsm.HELPER_KTIME:
            return NOW
        if n == bpflsm.HELPER_MAP_UPDATE:
            name = self._name(r[1])
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(KEYS[name]))
            self.tables.setdefault(name, {})[key] = bytes(self.mem.get(r[3] + i, 0) for i in range(VALUES.get(name, 8)))
            return 0
        if n == bpflsm.HELPER_MAP_DELETE:
            name = self._name(r[1])
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(KEYS[name]))
            self.found = [f for f in self.found if f[:2] != (name, key)]
            return 0 if self.tables.get(name, {}).pop(key, None) is not None else -2 & self.M64
        got = super().helper(n, r)
        if n == bpflsm.HELPER_MAP_LOOKUP and got:
            name = self._name(r[1])
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(KEYS[name]))
            size = len(self.tables[name][key])
            self.found.append((name, key, got, size))
            self.heap = max(self.heap, got + size)
        return got


def u32(x):
    return struct.pack("<I", x)


class GrantedLoads(unittest.TestCase):
    """Los dos programas ejecutados: el gancho `bpf` (la petición) y el de la carga concedida."""

    def setUp(self):
        self.tables = {"state": state(),
                       "nonadmins": {u32(BOB): u32(1)}, "admins": {u32(ADMIN): struct.pack("<Q", 77)},
                       "seq": {u32(0): b"\0" * 8}}

    def grant(self, asks=False, asked=True):
        return {"arg": 1, "asks": asks, "asked_fd": FD["asked"] if asks and asked else None}

    def machine(self, loginuid, pid=300, ptype=KPROBE, insns=40, session=SESSION):
        vm = Machine(self.tables, pid, loginuid, session=session)
        vm.put(CTX, 8, modguard.BPF_PROG_LOAD)
        vm.put(CTX + 8, 8, ATTR)
        vm.put(ATTR, 4, ptype)
        vm.put(ATTR + 4, 4, insns)
        return vm

    def request(self, g, *a, **kw):
        """El gancho `bpf`, con las cargas decididas en el otro."""
        code = modguard.bpf_program(OFF, FD["ids"], FD["procs"], FD["denied"], FD["state"], MAPS, FD["loads"], FD["seq"],
                                    win_fd=FD["win"], grant=g)
        return self.machine(*a, **kw).run(code, CTX)

    def granted(self, g, *a, **kw):
        code = bpfgrant.program(OFF, g, FD["state"], MAPS, FD["loads"], FD["seq"], FD["win"])
        return self.machine(*a, **kw).run(code, CTX)

    def records(self):
        mg = modguard.ModGuard.__new__(modguard.ModGuard)
        mg.loads_fd, mg.requests_on = FD["loads"], False
        store = self.tables.get("loads", {})

        def items(fd, ks, vs, limit=0):
            self.assertEqual((fd, ks, vs), (FD["loads"], KEYS["loads"], modguard.LOADS_VALUE))
            return dict(store)
        with mock.patch.object(modguard.b, "map_items", items), \
                mock.patch.object(modguard.b, "map_take", lambda fd, k, vs: store.pop(k)):
            return mg.loads()

    def test_a_request_leaves_nothing_until_the_kernel_grants_it(self):
        for asks in (False, True):
            with self.subTest(asks=asks):
                self.assertEqual(self.request(self.grant(asks), BOB, ptype=CGROUP_SKB, insns=2), "allow")
                self.assertEqual(self.records(), [])

    def test_the_objects_of_arx_are_still_its_own(self):
        self.tables.update(ids={struct.pack("<II", modguard.OBJ_MAP, 7): u32(1)}, procs={bpflsm.ident_key(500, TICKS): u32(1)})
        for asks in (False, True):
            self.tables.pop("denied", None)
            code = modguard.bpf_program(OFF, FD["ids"], FD["procs"], FD["denied"], FD["state"], MAPS, FD["loads"], FD["seq"],
                                        grant=self.grant(asks))
            for pid, obj, said in ((300, 7, "gone"), (300, 7, "gone"), (300, 8, "allow"), (500, 7, "allow")):
                with self.subTest(asks=asks, pid=pid, obj=obj):
                    vm = self.machine(0, pid=pid, ptype=obj)
                    vm.put(CTX, 8, modguard.BPF_MAP_GET_FD_BY_ID)
                    self.assertEqual(vm.run(code, CTX), said)

    def test_a_granted_load_from_an_account_that_does_not_administer_is_refused_and_recorded(self):
        g = self.grant()
        self.assertEqual(self.granted(g, BOB, ptype=CGROUP_SKB, insns=2), "deny")
        got = self.records()
        self.assertEqual([(e["pid"], e["class"], e["decision"], e["loginuid"], e["prog_type"], e["insns"]) for e in got],
                         [(300, "nonadmin", "denied", BOB, CGROUP_SKB, 2)])

    def test_the_older_hook_takes_what_was_asked_from_the_same_thread(self):
        g = self.grant(asks=True)
        self.assertEqual(self.request(g, BOB, pid=300, ptype=KPROBE, insns=40), "allow")
        self.assertEqual(self.request(g, ADMIN, pid=301, ptype=CGROUP_SKB, insns=2), "allow")
        self.assertEqual(self.granted(g, BOB, pid=300), "deny")
        self.assertEqual([(e["pid"], e["prog_type"], e["insns"]) for e in self.records()], [(300, KPROBE, 40)])

    def test_what_was_asked_for_a_load_is_not_left_for_the_next(self):
        g = self.grant(asks=True)
        self.request(g, BOB, pid=300, ptype=KPROBE, insns=40)
        self.request(g, BOB, pid=301, ptype=CGROUP_SKB, insns=2)
        self.assertEqual(self.granted(g, BOB, pid=300), "deny")
        self.assertEqual(len(self.tables["asked"]), 1)           # la del otro hilo sigue ahí
        self.assertEqual([(e["prog_type"], e["insns"]) for e in self.records()], [(KPROBE, 40)])
        self.assertEqual(self.granted(g, BOB, pid=300), "deny")  # sin apuntar qué pide: decide igual, sin tipo
        self.assertEqual([(e["prog_type"], e["insns"]) for e in self.records()], [(0, 0)])

    def test_the_older_hook_decides_the_same_without_it(self):
        for asked in (True, False):
            with self.subTest(asked=asked):
                self.assertEqual(self.granted(self.grant(asks=True, asked=asked), BOB), "deny")
                self.assertEqual([(e["decision"], e["prog_type"]) for e in self.records()], [("denied", 0)])

    def test_who_administers_and_services_are_recorded_and_let_through(self):
        for lu, decision in ((ADMIN, "admin"), (0xFFFFFFFF, "allowed")):
            with self.subTest(decision=decision):
                self.assertEqual(self.granted(self.grant(), lu), "allow")
                self.assertEqual([e["decision"] for e in self.records()], [decision])

    def test_only_watching_records_without_refusing(self):
        self.tables["state"] = state(enforce=0, flags=0)
        self.assertEqual(self.granted(self.grant(), BOB), "allow")
        self.assertEqual([e["decision"] for e in self.records()], ["observed"])

    def test_a_later_load_with_another_decision_does_not_replace_the_first(self):
        self.granted(self.grant(), BOB)
        self.granted(self.grant(), 0xFFFFFFFF, ptype=CGROUP_SKB)
        self.granted(self.grant(), BOB)
        self.assertEqual(sorted((e["pid"], e["decision"], e["n"]) for e in self.records()),
                         [(300, "allowed", 1), (300, "denied", 2)])

    def test_each_recorded_load_moves_the_counter_the_gate_watches(self):
        self.request(self.grant(asks=True), BOB)
        self.assertEqual(self.tables["seq"][u32(0)], b"\0" * 8)
        vm = self.machine(BOB)
        added = []
        put = vm.put
        vm.put = lambda a, size, v: (added.append((size, v)) if a >= 0x900000 and size == 8 else None, put(a, size, v))
        vm.run(bpfgrant.program(OFF, self.grant(), FD["state"], MAPS, FD["loads"], FD["seq"]), CTX)
        self.assertIn((8, 1), added)

    def test_an_open_window_is_only_of_the_session_that_opened_it(self):
        """Por los dos ganchos de la carga concedida y por el de la petición, cuando decide él."""
        def by_request(**who):
            code = modguard.bpf_program(OFF, FD["ids"], FD["procs"], FD["denied"], FD["state"], MAPS, FD["loads"], FD["seq"],
                                        win_fd=FD["win"])
            return self.machine(BOB, **who).run(code, CTX)

        def by_grant(asks):
            def run(**who):
                self.assertEqual(self.request(self.grant(asks), BOB, **who), "allow")
                return self.granted(self.grant(asks), BOB, **who)
            return run
        its = struct.pack("<II", BOB, SESSION)
        for name, run in (("bpf_prog_load", by_grant(False)), ("bpf_prog_alloc_security", by_grant(True)), ("bpf", by_request)):
            for case, until, win, session, want in (
                    ("la suya", NOW + 1, {its: NOW + 1}, SESSION, ("allow", "window")),
                    ("otra sesión de la misma cuenta", NOW + 1, {its: NOW + 1}, SESSION + 1, ("deny", "denied")),
                    ("la de otra cuenta", NOW + 1, {struct.pack("<II", ADMIN, SESSION): NOW + 1}, SESSION, ("deny", "denied")),
                    ("la abrió quien no es una sesión", NOW + 1, {}, SESSION, ("deny", "denied")),
                    ("la suya, que ya pasó", NOW + 1, {its: NOW}, SESSION, ("deny", "denied"))):
                with self.subTest(hook=name, case=case):
                    self.tables.update(state=state(window=until), win={k: struct.pack("<Q", v) for k, v in win.items()})
                    self.assertEqual((run(session=session), [e["decision"] for e in self.records()]), (want[0], [want[1]]))

    def test_without_that_hook_the_request_decides_as_before(self):
        code = modguard.bpf_program(OFF, FD["ids"], FD["procs"], FD["denied"], FD["state"], MAPS, FD["loads"], FD["seq"])
        self.assertEqual(self.machine(BOB).run(code, CTX), "deny")
        self.assertEqual([(e["decision"], e["prog_type"], e["insns"]) for e in self.records()], [("denied", KPROBE, 40)])


class WhichHook(unittest.TestCase):
    def pick(self, funcs):
        btf = mock.Mock(KIND_FUNC=12)
        btf.find = lambda kind, name: list(funcs).index(name) + 100 if name in funcs else None
        with mock.patch.object(kbrake, "func_params", lambda _b, name: funcs.get(name)):
            return bpfgrant.offsets(btf)

    def test_the_one_that_gets_the_request_is_preferred(self):
        new = {"bpf_lsm_bpf_prog_load": ["prog", "attr", "token"], "bpf_lsm_bpf_prog_alloc_security": ["aux"]}
        self.assertEqual({k: v for k, v in self.pick(new).items() if k != "btf_id"},
                         {"hook": "bpf_prog_load", "arg": 1, "asks": False, "asked_fd": None})

    def test_the_older_one_needs_what_was_asked(self):
        got = self.pick({"bpf_lsm_bpf_prog_alloc_security": ["aux"]})
        self.assertEqual((got["hook"], got["btf_id"], got["asks"]), ("bpf_prog_alloc_security", 100, True))

    def test_neither(self):
        self.assertIsNone(self.pick({"bpf_lsm_bpf": ["cmd", "attr", "size"]}))


class Attaching(unittest.TestCase):
    """ModGuard: el gancho de la carga concedida, enganchado antes que el de la petición; si no se puede, decide ese."""

    def build(self, asks=True, refuse=(), maps=True, refusals=99, who=None):
        self.log, self.fds, self.closed, self.maps = [], iter(range(100, 200)), [], {}
        left = [refusals]

        self.code = {}

        def load(code, btf_id, name=b"", **_kw):
            if name in refuse and left[0] > 0:
                left[0] -= 1
                raise bpflsm.BpfError(22, "no")
            fd = next(self.fds)
            self.log.append(("load", name, fd))
            self.code[name] = code
            return fd, ""

        def attach(fd):
            self.log.append(("attach", fd))
            return next(self.fds)
        g = {"hook": "bpf_prog_alloc_security" if asks else "bpf_prog_load", "btf_id": 9, "arg": 1, "asks": asks,
             "asked_fd": None}
        self.programs, self.offs = [], []
        real = modguard.bpf_program

        def program(*a, **kw):
            self.programs.append(kw.get("grant"))
            self.offs.append(a[0])
            return real(*a, **kw)
        m = mock.Mock()
        m.fds_dict = lambda: MAPS

        def create(ks, vs, n, name, *a, **kw):
            self.maps[name] = (ks, vs)
            return next(self.fds)
        with mock.patch.object(modguard.b, "map_create", create), \
                mock.patch.object(modguard.b, "prog_load", load), mock.patch.object(modguard.b, "attach", attach), \
                mock.patch.object(modguard, "load_program", lambda *a, **kw: b""), \
                mock.patch.object(modguard, "bpf_program", program), \
                mock.patch.object(modguard, "offsets", lambda btf: {"hooks": {"read": 1, "load": 2, "bpf": 3}, **OFF, "who": who}), \
                mock.patch.object(modguard.b, "BTF", lambda data: None), \
                mock.patch.object(bpfgrant, "offsets", lambda btf: dict(g)), \
                mock.patch.object(modguard.os, "close", self.closed.append), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")):
            return modguard.ModGuard(maps=m if maps else None)

    def names(self):
        return [x[1] for x in self.log if x[0] == "load"]

    def test_it_is_attached_before_the_request_stops_deciding(self):
        mg = self.build()
        self.assertEqual(self.names(), [b"arx_mod_read", b"arx_mod_load", b"arx_mod_grant", b"arx_mod_bpf"])
        grant = next(x[2] for x in self.log if x[:2] == ("load", b"arx_mod_grant"))
        self.assertLess(self.log.index(("attach", grant)), self.log.index(next(x for x in self.log if b"arx_mod_bpf" in x)))
        self.assertTrue(mg.bpf_loads)
        self.assertEqual([p["asked_fd"] for p in self.programs], [mg.grant["asked_fd"]])
        self.assertIn(mg.grant["asked_fd"], mg.own_fds())        # lo suyo es de Arx: nadie más lo pide por su id
        self.assertIn(grant, mg.own_fds())
        self.assertEqual(len(mg.links), 4)                       # los cuatro enganches se guardan: cerrar uno lo suelta
        self.assertTrue(set(mg.links) <= set(mg.own_fds()))
        self.assertEqual((self.maps[b"arx_mod_loads"], self.maps[b"arx_mod_asked"]), ((8, modguard.LOADS_VALUE), (8, 8)))

    def test_if_the_kernel_does_not_take_it_the_request_decides(self):
        mg = self.build(refuse=(b"arx_mod_grant",))
        self.assertIsNone(mg.grant)
        self.assertEqual(self.programs, [None])
        self.assertTrue(mg.bpf_loads)
        self.assertEqual(len(self.closed), 1)                    # el mapa que ya no usa nadie

    def test_whichever_decides_looks_at_whose_window_it_is(self):
        for asks, refuse, decides in ((True, (), b"arx_mod_grant"), (False, (), b"arx_mod_grant"),
                                      (True, (b"arx_mod_grant",), b"arx_mod_bpf")):
            with self.subTest(asks=asks, decides=decides):
                mg = self.build(asks=asks, refuse=refuse)
                self.assertIn(bpflsm.ld_map_fd(1, mg.win_fd), self.code[decides])

    def test_the_loads_are_still_read_if_only_the_request_program_is_refused(self):
        mg = self.build(refuse=(b"arx_mod_bpf",), refusals=2)
        self.assertEqual(self.names()[-1], b"arx_mod_bpf")       # el de reserva, sin lo de las cargas
        self.assertIsNotNone(mg.grant)
        self.assertTrue(mg.bpf_loads)

    def test_what_was_asked_is_still_recorded_without_telling_the_questions_apart(self):
        """Si el núcleo no deja ver si una petición era una pregunta, el tipo y el tamaño siguen, y se dice por qué."""
        who = modguard._who_fields(mock.Mock(member=lambda *a: 8, size=lambda name: 152))

        def build(refusals, **kw):
            mg = self.build(refuse=(b"arx_mod_bpf",), refusals=refusals, who=who, **kw)
            self.assertTrue(mg.off["who"])                       # quién la hace lo apunta el otro gancho
            return mg, len(self.programs), [bool(o["who"]) for o in self.offs]
        mg, tries, asked = build(0)
        self.assertEqual((mg.who_why, tries, asked), (None, 1, [True]))
        mg, tries, asked = build(1)
        self.assertEqual((tries, asked), (2, [True, False]))
        self.assertEqual([p["asked_fd"] for p in self.programs], [mg.grant["asked_fd"]] * 2)
        self.assertIn("no", mg.who_why)
        mg, tries, _asked = build(2)                             # ni así: el de siempre, y se dice
        self.assertEqual((self.programs[-1], tries), (None, 3))
        self.assertIn("no", mg.who_why)
        mg, tries, _asked = build(1, asks=False)                 # el otro recibe la petición: no se pierde nada
        self.assertEqual((mg.who_why, tries), (None, 2))
        self.build(refuse=(b"arx_mod_bpf",), refusals=1)         # sin esos campos no hay nada que quitarle: no se repite igual
        self.assertEqual([p is None for p in self.programs], [False, True])

    def test_without_the_session_maps_there_is_nobody_to_classify(self):
        mg = self.build(maps=False)
        self.assertIsNone(mg.grant)
        self.assertFalse(mg.bpf_loads)
        self.assertNotIn(b"arx_mod_grant", self.names())


EXE = "/usr/lib/systemd/systemd-executor"
PID = 999999941
AT = 1797607201.580
RUN0 = "run-p800-i41"


def login(auid=BOB, old=4294967295, uid=0, pid=PID, serial=11):
    return (f"type=LOGIN msg=audit({AT:.3f}:{serial}): pid={pid} uid={uid} subj=unconfined old-auid={old} auid={auid} "
            f"tty=(none) old-ses=4294967295 ses=3 res=1")


def syscall(ppid=1, exe=EXE, pid=PID, serial=11, comm="(systemd)"):
    return (f"type=SYSCALL msg=audit({AT:.3f}:{serial}): arch=c000003e syscall=1 success=yes exit=4 ppid={ppid} "
            f"pid={pid} auid={BOB} uid=0 comm=\"{comm}\" exe=\"{exe}\" key=(null)")


def started(uid=BOB, after=0.4, pid=1, serial=12):
    return (f"type=SERVICE_START msg=audit({AT + after:.3f}:{serial}): pid={pid} uid=0 auid=4294967295 ses=4294967295 "
            f"subj=unconfined msg='unit=user@{uid} comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? "
            f"terminal=? res=success'")


class WhoSetsALoginuid(unittest.TestCase):
    def setUp(self):
        for k in ("login_wait", "login_starts", "login_owed", "login_main"):
            kcover._state.pop(k, None)
            self.addCleanup(kcover._state.pop, k, None)
        self.units = {}                      # unidad → lo que dice systemd
        self.asked = []
        self.cgroup, self.born, self.file, self.package = "", None, True, "intact"

        def show(unit, props):
            self.asked.append(unit)
            return self.units.get(unit, {"MainPID": "0", "ExecMainPID": "0", "ControlPID": "0"}) \
                if self.units is not None else {}
        for target, name, value in (
                (selfprotect, "_systemd_show", show), (kcover, "_cgroup_text", lambda pid: self.cgroup),
                (procid, "started_at", lambda pid: self.born),
                (procid, "trusted_file", lambda p: object() if self.file else None),
                (procid, "package_state", lambda p: self.package)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def alive(self, unit=f"user@{BOB}.service", slice_=f"user.slice/user-{BOB}.slice"):
        self.born, self.cgroup = AT - 0.1, f"0::/{slice_}/{unit}/init.scope\n"

    def records(self, *records, starts=()):
        return [(f["sev"], f["target"]["loginuid"]) for f in
                kcover.login_records([list(records)], kcover.unit_starts([[s] for s in starts]))]

    def test_the_main_process_of_the_accounts_systemd(self):
        self.alive()
        self.units[f"user@{BOB}.service"] = {"MainPID": str(PID), "PAMName": "systemd-user", "User": str(BOB)}
        self.assertEqual(self.records(login(), syscall()), [])

    def test_another_process_with_that_program_is_told(self):
        self.alive()
        self.units[f"user@{BOB}.service"] = {"MainPID": "4242", "ExecMainPID": "4242", "ControlPID": "0"}
        got = kcover.login_records([[login(), syscall()]], [(AT + 0.4, BOB)])     # vivo: no vale el arranque de otro
        self.assertEqual([(f["sev"], f["kind"]) for f in got], [("med", "self_tamper")])
        self.assertIn("systemd no lo lanzó", got[0]["detail"])

    def test_the_systemd_of_one_account_does_not_open_the_session_of_another(self):
        self.alive()
        self.units[f"user@{BOB}.service"] = {"MainPID": str(PID), "PAMName": "systemd-user", "User": str(BOB)}
        self.assertEqual(self.records(login(auid=ADMIN), syscall()), [("med", ADMIN)])

    def test_changing_one_that_was_already_set_is_told(self):
        self.alive()
        self.units[f"user@{BOB}.service"] = {"MainPID": str(PID), "PAMName": "systemd-user", "User": str(BOB)}
        got = kcover.login_records([[login(old=ADMIN), syscall()]])
        self.assertEqual([(f["sev"], f["target"]["old_loginuid"], f["target"]["loginuid"]) for f in got],
                         [("med", ADMIN, BOB)])
        self.assertIn(f"de {ADMIN} a {BOB}", got[0]["detail"])
        self.assertEqual(kcover.login_records([[login(old=BOB), syscall()]]), [])     # el mismo: no cambió nada

    def test_the_parent_has_to_be_pid_1(self):
        self.alive()
        self.units[f"user@{BOB}.service"] = {"MainPID": str(PID)}
        self.assertEqual(self.records(login(), syscall(ppid=900)), [("med", BOB)])

    def test_the_program_has_to_be_the_one_of_its_package(self):
        self.alive()
        self.units[f"user@{BOB}.service"] = {"MainPID": str(PID)}
        for file, package in ((True, "modified"), (True, "foreign"), (False, "intact")):
            with self.subTest(file=file, package=package):
                self.file, self.package = file, package
                self.assertEqual(self.records(login(), syscall()), [("med", BOB)])
        self.file, self.package = True, None                    # sin gestor de paquetes que conteste
        self.assertEqual(self.records(login(), syscall()), [])
        self.assertEqual(self.records(login(), syscall(exe="/opt/x/systemd-executor")), [("med", BOB)])

    def test_an_installed_unit_with_its_own_pam_session(self):
        self.alive("copia.service", "system.slice")
        unit = {"ControlPID": str(PID), "PAMName": "login", "User": str(BOB), "Transient": "no"}
        for change, told in (({}, []), ({"PAMName": ""}, [("med", BOB)]), ({"User": str(ADMIN)}, [("med", BOB)]),
                             ({"Transient": "yes"}, [("med", BOB)]), ({"ControlPID": "7"}, [("med", BOB)])):
            with self.subTest(change=change):
                self.units["copia.service"] = {**unit, **change}
                self.assertEqual(self.records(login(), syscall()), told)

    def test_one_that_already_ended_by_the_start_pid_1_recorded(self):
        self.assertEqual(self.records(login(), syscall(), starts=[started()]), [])
        self.assertEqual(self.records(login(), syscall()), [("med", BOB)])
        for other in (started(uid=ADMIN), started(pid=812), started(after=300), started(after=-30)):
            self.assertEqual(self.records(login(), syscall(), starts=[other]), [("med", BOB)], other)

    def test_one_that_already_ended_and_systemd_remembers(self):
        """Al terminar, systemd quita el principal de ahora y guarda cuál fue."""
        self.units[f"user@{BOB}.service"] = {"MainPID": "0", "ExecMainPID": str(PID), "ControlPID": "0"}
        self.assertEqual(self.records(login(), syscall()), [])

    def test_only_root_opens_the_session_of_a_unit(self):
        self.alive()
        self.units[f"user@{BOB}.service"] = {"MainPID": str(PID)}
        got = kcover.login_records([[login(uid=BOB), syscall()]])
        self.assertEqual([f["sev"] for f in got], ["med"])
        self.assertNotIn("systemd no lo lanzó", got[0]["detail"])

    def test_each_start_stands_for_one_process(self):
        two = [[login(), syscall()], [login(pid=PID + 1, serial=13), syscall(pid=PID + 1, serial=13)]]
        self.assertEqual([f["target"]["pid"] for f in kcover.login_records(two, [(AT + 0.4, BOB)])], [PID + 1])
        self.assertEqual(kcover.login_records(two, [(AT + 0.4, BOB), (AT + 0.6, BOB)]), [])

    def test_the_start_of_the_one_systemd_recognises_is_its_own(self):
        """También si su registro se lee después que el proceso: no queda para otro de la misma cuenta que ya terminó."""
        self.units[f"user@{BOB}.service"] = {"MainPID": str(PID)}
        self.cgroup = f"0::/user.slice/user-{BOB}.slice/user@{BOB}.service/init.scope\n"
        first, other = [login(), syscall()], [login(pid=PID + 1, serial=13), syscall(pid=PID + 1, serial=13)]
        clock, queue = [5000.0], {}
        with mock.patch.object(procid, "started_at", lambda pid: AT - 0.1 if pid == PID else None), \
                mock.patch.object(sensors, "_audit_new", lambda key: queue.pop(key, [])), \
                mock.patch.object(kcover.time, "monotonic", lambda: clock[0]):
            for name, rounds, told in (
                    ("a la vez", [([first, other], [[started()]])], [PID + 1]),
                    ("después", [([first], []), ([other], [[started()]])], [PID + 1]),
                    ("cada uno el suyo", [([first], []), ([other], [[started()], [started(after=0.6)]])], []),
                    ("el de otra cuenta", [([first], []), ([other], [[started(uid=ADMIN)], [started()]])], [PID + 1])):
                with self.subTest(name):
                    kcover._state.update(login_owed=[], login_main={})
                    got = []
                    for logins, units in rounds:
                        queue.update(arx_login=logins, arx_units=units)
                        got += kcover.login_records()
                    self.assertEqual([f["target"]["pid"] for f in got], told)
            queue.update(arx_login=[first], arx_units=[])
            kcover.login_records()
            self.assertEqual(kcover._state["login_owed"], [(AT, BOB, clock[0])])
            clock[0] += kcover.LOGIN_WAIT_S                       # no llegó nunca: deja de esperarse
            kcover.login_records()
            self.assertEqual(kcover._state["login_owed"], [])

    def test_the_start_of_the_one_that_runs_now_is_kept_for_it(self):
        """Uno que ya terminó no lo gasta aunque se lea antes, ni si el registro del que corre llega en otra lectura."""
        unit = {"MainPID": str(PID), "PAMName": "systemd-user", "User": str(BOB)}
        self.cgroup = f"0::/user.slice/user-{BOB}.slice/user@{BOB}.service/init.scope\n"
        now, ended = [login(), syscall()], [login(pid=PID + 1, serial=13), syscall(pid=PID + 1, serial=13)]
        s, before = started(), started(after=-0.5)
        for name, main, born, rounds, told in (
                ("antes", PID, AT - 0.1, [([ended, now], [s])], [PID + 1]),
                ("en otra lectura", PID, AT - 0.1, [([ended], [s]), ([now], [])], [PID + 1]),
                ("con el suyo", PID, AT - 0.1, [([ended, now], [before, s])], []),
                ("el suyo ya contó", PID, AT - 0.1, [([now], [s]), ([ended], [started(after=0.6)])], []),
                ("nació después", PID, AT + 0.5, [([ended], [s])], []),
                ("el de otra cuenta", PID, AT - 0.1, [([ended], [s, started(uid=ADMIN, after=0.6)])], [PID + 1]),
                ("ninguno corre", 0, None, [([ended], [s])], [])):
            with self.subTest(name), mock.patch.object(procid, "started_at", lambda pid: born if pid == PID else None):
                for k in ("login_owed", "login_main", "login_starts"):
                    kcover._state.pop(k, None)
                self.units[f"user@{BOB}.service"] = {**unit, "MainPID": str(main)}
                got = [f for logins, units in rounds for f in kcover.login_records(logins, kcover.unit_starts([[u] for u in units]))]
                self.assertEqual([f["target"]["pid"] for f in got], told)

    def test_the_start_waits_for_what_systemd_says_too(self):
        """Sin su respuesta no se sabe de quién es el arranque: no vale por uno que ya terminó."""
        self.units = None
        queue = {"arx_login": [[login(), syscall()]], "arx_units": [[started()]]}
        with mock.patch.object(sensors, "_audit_new", lambda key: queue.pop(key, [])):
            self.assertEqual(kcover.login_records(), [])
            self.assertEqual(len(kcover._state["login_wait"]), 1)
            self.units = {f"user@{BOB}.service": {"MainPID": str(PID + 1)}}
            with mock.patch.object(procid, "started_at", lambda pid: AT - 0.1 if pid == PID + 1 else None):
                self.assertEqual([f["target"]["pid"] for f in kcover.login_records()], [PID])

    def test_a_number_that_went_to_another_process_counts_as_ended(self):
        self.alive("nginx.service", "system.slice")
        self.born = AT + 40
        self.assertEqual(self.records(login(), syscall(), starts=[started()]), [])
        self.units["nginx.service"] = {"MainPID": str(PID), "PAMName": "login", "User": str(BOB), "Transient": "no"}
        self.asked.clear()
        self.assertEqual(self.records(login(), syscall()), [("med", BOB)])     # lo que sea el de ahora no dice nada del de antes
        self.assertEqual(self.asked, [f"user@{BOB}.service"])

    def test_it_waits_while_systemd_does_not_answer(self):
        self.units = None
        clock = [5000.0]
        queue = {"arx_login": [[login(), syscall()], [login(pid=PID + 1, serial=14), syscall(pid=PID + 1, serial=14)]],
                 "arx_units": []}
        with mock.patch.object(sensors, "_audit_new", lambda key: queue.pop(key, [])), \
                mock.patch.object(kcover.time, "monotonic", lambda: clock[0]):
            self.assertEqual(kcover.login_records(), [])
            self.assertEqual(len(self.asked), 1)                 # no contestó a uno: a los demás no se les pregunta
            queue["arx_units"] = [[started()]]
            self.units = {}
            clock[0] += 60                                        # contesta: uno con su arranque; el otro, no
            self.assertEqual([f["target"]["pid"] for f in kcover.login_records()], [PID + 1])
            self.assertEqual(kcover.login_records(), [])
            self.units, queue["arx_login"] = None, [[login(), syscall()]]
            self.assertEqual(kcover.login_records(), [])
            clock[0] += kcover.LOGIN_WAIT_S + 1
            self.assertEqual(len(kcover.login_records()), 1)      # no contestó nunca: se dice

    def test_a_start_read_while_waiting_is_kept(self):
        self.units = None
        self.alive()
        queue = {"arx_login": [[login(), syscall()]], "arx_units": [[started()]]}
        with mock.patch.object(sensors, "_audit_new", lambda key: queue.pop(key, [])):
            self.assertEqual(kcover.login_records(), [])
            self.units, self.born, self.cgroup = {}, None, ""
            self.assertEqual(kcover.login_records(), [])
            self.assertEqual((kcover._state["login_wait"], kcover._state["login_starts"]), ([], []))
            queue["arx_units"] = [[started()]]
            self.assertEqual(kcover.login_records(), [])
            self.assertEqual(kcover._state["login_starts"], [])       # nadie espera: un arranque no vale para más tarde

    def test_the_audit_reader_keeps_the_sessions_pid_1_started(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        log = os.path.join(tmp, "audit.log")
        with open(log, "w", encoding="utf-8", newline="\n") as f:
            f.write("type=DAEMON_START msg=audit(1797600000.000:1): op=start\n")
        sensors._audit_pending.clear()
        self.addCleanup(sensors._audit_pending.clear)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(tmp, "s")}), \
                mock.patch.object(sensors, "_audit_log_path", lambda: log):
            sensors._audit_poll()
            with open(log, "a", encoding="utf-8", newline="\n") as f:
                f.write("\n".join([login(), syscall(), started(), started(pid=812, serial=15),
                                   started().replace("user@1001", "cron"), started().replace("user@1001", RUN0),
                                   "type=SYSCALL msg=audit(1797607299.000:16): pid=1 exe=\"/bin/true\""]) + "\n")
            sensors._audit_poll()
            self.assertEqual(sensors._audit_pending["arx_units"], [[started()], [started().replace("user@1001", RUN0)]])
            self.assertEqual(kcover.login_records(), [])
            self.assertNotIn("arx_units", sensors._audit_pending)


class WhoAsksWithRun0(WhoSetsALoginuid):
    """run0 le pide a systemd una sesión de otra cuenta: se dice quién la pidió."""
    UNIT = f"{RUN0}.service"

    def setUp(self):
        super().setUp()
        kexec._runs.clear()
        self.addCleanup(kexec._runs.clear)
        self.admins = {ADMIN: True, BOB: False}
        for name, value in (("_is_admin", lambda uid: self.admins.get(uid)), ("_name", lambda uid: {ADMIN: "ana", BOB: "bob"}.get(uid))):
            p = mock.patch.object(privwatch, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.ran()

    def ran(self, loginuid=ADMIN, account="1001", pid=800, ino=41, **k):
        kexec._runs.append({"at": AT - 30, "pid": pid, "unit": None, "uid": ADMIN, "ino": ino, "loginuid": loginuid, "cgroup": "",
                            "run0": account, **k})

    def session(self, **change):
        self.alive(self.UNIT, "system.slice")
        self.units[self.UNIT] = {"MainPID": str(PID), "PAMName": "systemd-run0", "User": "1001", "Transient": "yes", **change}

    def said(self, *starts, comm="(sh)"):
        kcover._state["login_owed"] = []
        return [(f["kind"], f["sev"], f["target"].get("requested_by"), f["detail"]) for f in
                kcover.login_records([[login(), syscall(comm=comm)]], kcover.unit_starts([[s] for s in starts]))]

    def test_it_is_recorded_with_who_asked(self):
        self.session()
        want = [("run0_session", "info", ADMIN, f"ana abrió una sesión de bob con run0 (pid {PID})")]
        self.assertEqual(self.said(), want)
        self.admins.clear()                                                   # aún no se sabe quién administra
        self.assertEqual(self.said(), want)

    def test_without_an_administrator_behind_it_is_told(self):
        self.session()
        self.admins[ADMIN] = False
        self.assertEqual(self.said(), [("self_tamper", "med", ADMIN, f"ana, que no administra, abrió una sesión de bob con run0 (pid {PID})")])
        kexec._runs.clear()
        self.ran(loginuid=None)                                               # lo lanzó un servicio
        unknown = [("self_tamper", "med", None, f"se abrió una sesión de bob como lo hace run0 (pid {PID}), y no se sabe quién la pidió")]
        self.assertEqual(self.said(), unknown)
        kexec._runs.clear()
        self.assertEqual(self.said(), unknown)
        self.ran(ino=42)                                                      # otro proceso que tuvo ese número
        self.assertEqual(self.said(), unknown)

    def test_what_systemd_says_of_that_unit_has_to_fit(self):
        for change in ({"PAMName": "login"}, {"PAMName": ""}, {"User": str(ADMIN)}, {"User": ""}, {"MainPID": "7"},
                       {"MainPID": "7", "ControlPID": str(PID)}, {"MainPID": "0", "ExecMainPID": str(PID)}):
            with self.subTest(change=change):
                self.session(**change)
                (kind, sev, who, detail), = self.said()
                self.assertEqual((kind, sev, who), ("self_tamper", "med", None))
                self.assertIn("systemd no lo lanzó", detail)

    def test_a_session_of_root(self):
        self.session(User="")
        got = kcover.login_records([[login(auid=0), syscall(comm="(sh)")]], [])
        self.assertEqual([(f["kind"], f["target"]["requested_by"]) for f in got], [("run0_session", ADMIN)])

    def test_one_that_already_ended(self):
        start = started().replace("user@1001", RUN0)
        self.assertEqual([x[:3] for x in self.said(start)], [("run0_session", "info", ADMIN)])
        told = [("self_tamper", "med", None)]
        for other in (started().replace("user@1001", "run-p800-i42"), started(after=300).replace("user@1001", RUN0),
                      started(pid=812).replace("user@1001", RUN0), started()):
            with self.subTest(other=other):
                self.assertEqual([x[:3] for x in self.said(other)], told)
        kexec._runs.clear()
        self.assertEqual([x[:3] for x in self.said(start)], told)
        for account in ("1000", "root", None):                               # pidió la sesión de otra cuenta
            self.ran(account=account)
            self.assertEqual([x[:3] for x in self.said(start)], told, account)
        kexec._runs[-1].pop("run0")                                          # systemd-run, sin ser run0
        self.assertEqual([x[:3] for x in self.said(start)], told)

    def test_each_start_stands_for_one_of_them(self):
        start = (AT + 0.4, RUN0)
        two = [[login(), syscall(comm="(sh)")], [login(pid=PID + 1, serial=13), syscall(pid=PID + 1, serial=13, comm="(sh)")]]
        self.assertEqual([f["kind"] for f in kcover.login_records(two, [start])], ["run0_session", "self_tamper"])
        self.session()
        with mock.patch.object(procid, "started_at", lambda pid: AT - 0.1 if pid == PID else None):
            self.assertEqual([f["kind"] for f in kcover.login_records(two, [start])], ["run0_session", "self_tamper"])
            self.assertEqual(kcover._state["login_owed"], [])
            kcover.login_records(two[:1], [])
            self.assertEqual([o[:2] for o in kcover._state["login_owed"]], [(AT, RUN0)])

    def test_the_first_session_of_the_account_starts_its_systemd_too(self):
        """La sesión de run0 y el `user@UID.service` que trae consigo, ya terminados los dos: cada uno con su arranque."""
        both = [[login(), syscall(comm="(sh)")], [login(pid=PID + 1, serial=13), syscall(pid=PID + 1, serial=13)]]
        starts = [(AT + 0.3, BOB), (AT + 0.4, RUN0)]
        for events in (both, both[::-1]):
            self.assertEqual([(f["kind"], f["target"]["pid"]) for f in kcover.login_records(events, list(starts))],
                             [("run0_session", PID)])


class WhoAskedForAUnit(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        kexec._runs.clear()
        self.addCleanup(kexec._runs.clear)

    def note(self, *argv, pid=800, ino=41, loginuid="1000"):
        os.makedirs(f"{self.proc}/{pid}", exist_ok=True)
        for name, text in (("cmdline", "\0".join(argv) + "\0"), ("loginuid", loginuid), ("cgroup", "0::/a.scope\n")):
            with open(f"{self.proc}/{pid}/{name}", "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        with mock.patch.object(kexec, "_pidfd_inode", lambda pid: ino):
            kexec._note_run(pid, self.proc, 100.0)
        return kexec._runs[-1]

    def test_the_account_run0_asks_for(self):
        for argv, unit, account in (
                (("run0",), None, "root"), (("/usr/bin/run0", "-u", "bob", "id"), None, "bob"), (("run0", "-ubob", "id"), None, "bob"),
                (("run0", "--user=bob"), None, "bob"), (("run0", "--user", "bob", "--unit=x"), "x", "bob"),
                (("run0", "--unit", "x", "-D", "-u", "id"), "x", "root"),        # `-u` es el directorio de -D
                (("run0", "ps", "-u", "bob"), None, "root"),                     # y aquí, de la orden
                (("run0", "-u", "ana", "-u", "bob"), None, "bob"), (("run0", "--nose", "-u", "bob"), None, None)):
            with self.subTest(argv=argv):
                r = self.note(*argv)
                self.assertEqual((r["unit"], r["run0"], r["ino"], r["loginuid"]), (unit, account, 41, 1000))
        r = self.note("systemd-run", "-u", "x", "id")
        self.assertEqual((r["unit"], "run0" in r), ("x", False))

    def test_the_name_of_the_unit_says_which_process_asked(self):
        self.note("run0", "id", pid=800)
        self.note("run0", "id", pid=801, ino=None)
        for unit, pid in (("run-p800-i41.service", 800), ("run-p800-i41", 800), ("run-p801-i7.service", 801),
                          ("run-p800-i42.service", None), ("run-p802-i41.service", None)):
            with self.subTest(unit=unit):
                self.assertEqual((kexec.requester_of(unit, 100.5) or {}).get("pid"), pid)
        self.note("run0", "-u", "bob", "id", pid=801, ino=None)              # el número se repite: el último que lo tuvo
        self.assertEqual(kexec.requester_of("run-p801-i7", None)["run0"], "bob")
        self.note("systemd-run", "--unit=run-p800-i41", "id", pid=803)       # quien la nombró a mano es quien la pidió
        self.assertEqual(kexec.requester_of("run-p800-i41.service", None)["pid"], 803)

    def test_the_number_of_a_process(self):
        if not hasattr(os, "pidfd_open"):
            self.assertIsNone(kexec._pidfd_inode(os.getpid()))
            return
        self.assertEqual(kexec._pidfd_inode(os.getpid()), kexec._pidfd_inode(os.getpid()))
        self.assertIsNotNone(kexec._pidfd_inode(os.getpid()))
        self.assertIsNone(kexec._pidfd_inode(2 ** 22 + 5))


class WhatTheMapHolds(unittest.TestCase):
    def test_the_shared_stack_is_not_stepped_on(self):
        """Lo que apunta bpfgrant va fuera del registro de la carga y de los huecos de kguard.classify."""
        used = [(modguard.LV, modguard.LV + modguard.LOADS_VALUE), (kguard.SCRATCH, kguard.SCRATCH + 8),
                (kguard.SC3, kguard.SC3 + 8), (-16, 0)]
        for at in (bpfgrant.KEY_AT, bpfgrant.VALUE_AT):
            self.assertTrue(all(at + 8 <= lo or at >= hi for lo, hi in used), at)
        self.assertGreaterEqual(abs(bpfgrant.KEY_AT - bpfgrant.VALUE_AT), 8)


if __name__ == "__main__":
    unittest.main()

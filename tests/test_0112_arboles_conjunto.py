"""0.1.2 · los árboles de Arx en el conjunto fijado: lo que guarda sus ficheros vive en el conjunto de los secretos.

Sus mapas (las raíces, la muerte y el permiso del gate, la ventana, la transacción del paquete, lo permitido y las
autorizaciones de una sola vez) y sus programas entran en el conjunto como los de siempre: al crearlo, al reponerlo, al
subir uno de antes y al pasar a otro conjunto, sin que en medio quede nada sin guardar. Aquí, los trozos de los
programas ejecutados en un núcleo de mentira, lo que el gate escribe en esos mapas y cuándo, y el paso a un conjunto
nuevo cuando el heredado no tiene sitio.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import inspect  # noqa: E402
import io  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, obstime  # noqa: E402
from arx.modules import bpflsm, coreguard, hookmode, selfprotect, treeops  # noqa: E402
from arx.modules.bpflsm import assemble, exit_, ldx_dw, mov_imm, mov_reg  # noqa: E402
from test_0112_pinroot import VM, _step  # noqa: E402

OFF = {"group_leader": 400, "start": 500, "tgid": 84, "pid": 80, "real_parent": 600, "i_ino": 64, "i_sb": 40,
       "s_dev": 16, "d_name": 32, "qstr_name": 8}
MAPS = {"who": 3, "lead": 9, "gone": 10, "left": 12, "roots": 13, "store": 14, "tx": 15, "allow": 17,
        "code": 19}
KEYS = {n: bpflsm.SEC_MAP_SPECS[n][0] for n in MAPS}
SEC = 1_000_000_000


class TreeVM(VM):
    """El núcleo de mentira de pinroot y lo que usan los trozos de los árboles: restar, «mayor que» sin signo, la hora del
    núcleo, borrar de un mapa, leer una cadena y valores del tamaño de cada mapa."""

    def __init__(self, *a, now=1000 * SEC, **kw):
        super().__init__(*a, **kw)
        self.now = now
        self.calls = []

    def run(self, code, ctx):
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(20000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            if op in (0x56, 0x16):
                pc += 1
                if ((r[dst] & 0xFFFFFFFF) == (imm & 0xFFFFFFFF)) == (op == 0x16):
                    pc += off
                continue
            if op in (0x5D, 0x1D):
                pc += 1
                if (r[dst] == r[src]) == (op == 0x1D):
                    pc += off
                continue
            if op == 0x1F:
                r[dst] = (r[dst] - r[src]) & self.M64
                pc += 1
                continue
            if op in (0x25, 0x2D):
                pc += 1
                if r[dst] > (r[src] if op == 0x2D else imm & self.M64):
                    pc += off
                continue
            got = _step(self, insns, pc, r)
            if isinstance(got, str):
                return got
            pc = got
        raise AssertionError("no termina")

    def _name(self, r):
        return {v: k for k, v in self.maps.items()}[r[1][1]]

    def helper(self, n, r):
        if n == bpflsm.HELPER_KTIME:
            return self.now
        if n == bpflsm.HELPER_PROBE_READ_KERNEL_STR:
            i = 0
            while i < r[2] - 1:
                c = self.mem.get(r[3] + i, 0)
                self.mem[r[1] + i] = c
                if c == 0:
                    return i + 1
                i += 1
            self.mem[r[1] + i] = 0
            return i + 1
        if n in (bpflsm.HELPER_MAP_LOOKUP, bpflsm.HELPER_MAP_UPDATE, bpflsm.HELPER_MAP_DELETE):
            name = self._name(r)
            ks, vs = bpflsm.SEC_MAP_SPECS[name][0], bpflsm.SEC_MAP_SPECS[name][1]
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(ks))
            t = self.tables.setdefault(name, {})
            self.calls.append((n, name, key))
            if n == bpflsm.HELPER_MAP_DELETE:
                return 0 if t.pop(key, None) is not None else -2 & self.M64
            if n == bpflsm.HELPER_MAP_UPDATE:
                t[key] = bytes(self.mem.get(r[3] + i, 0) for i in range(vs))
                return 0
            val = t.get(key)
            if val is None:
                return 0
            a, self.heap = self.heap, self.heap + max(64, len(val))
            for i, byte in enumerate(val):
                self.mem[a + i] = byte
            return a
        return super().helper(n, r)


class _Task:
    """Tareas en la memoria del núcleo de mentira: current, su líder y la cadena de real_parent."""
    GATE, GUARD, RELAY, OUTSIDER, TICKS = 7770, 7780, 7790, 6660, 4321

    def kernel(self, pid, tables, now=1000 * SEC, chain=()):
        """`chain`: (tgid, ticks) de los antecesores de current, del padre hacia arriba; el último es su propio padre."""
        task, leader = 0x6000, 0x7000
        vm = TreeVM(MAPS, tables, KEYS, pid, task=[task], now=now)
        self.calls = vm.calls
        vm.put(task + OFF["group_leader"], 8, leader)
        vm.put(leader + OFF["tgid"], 4, pid)
        vm.put(leader + OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK + 7)
        cur = task
        for i, (tgid, ticks) in enumerate(chain):
            t = 0x100000 + 0x1000 * i
            vm.put(t + OFF["group_leader"], 8, t)
            vm.put(t + OFF["tgid"], 4, tgid)
            vm.put(t + OFF["start"], 8, ticks * bpflsm.NSEC_PER_TICK)
            vm.put(cur + OFF["real_parent"], 8, t)
            cur = t
        vm.put(cur + OFF["real_parent"], 8, cur)       # init_task: su padre es él mismo
        return vm

    def who(self, *entries):
        return {bpflsm.who_key(tgid, role, self.TICKS): struct.pack("<I", 1) for tgid, role in entries}

    @staticmethod
    def left(**slots):
        names = {"at": bpflsm.LEFT_AT, "permit": bpflsm.LEFT_PERMIT, "window": bpflsm.LEFT_WINDOW}
        return {struct.pack("<I", names[k]): struct.pack("<Q", v) for k, v in slots.items()}


def _verdicts(snippet: list) -> bytes:
    """Un trozo entre dos salidas: `deny`, `allow` y lo que sigue (exit 7: la regla del programa)."""
    return assemble([*snippet, mov_imm(0, 7), exit_(),
                     "deny", mov_imm(0, -bpflsm.EPERM), exit_(),
                     "allow", mov_imm(0, 0), exit_()])


class TheDeathOfTheGateIsNoted(_Task, unittest.TestCase):
    """l_tree_free (task_free): la muerte del líder de verdad del GATE registrado se apunta en `left` con la hora del
    núcleo; la de un hilo, la de una tarea que no llegó a nacer, la del guardián o la de alguien de fuera, no."""

    def free(self, pid, tgid, role=bpflsm.ROLE_GATE, registered=True, leader=None, now=5000 * SEC):
        tables = {"who": self.who((tgid, role)) if registered else {}, "left": {}}
        vm = self.kernel(pid, tables, now=now)
        ctx, task = 0x1000, 0x8000
        vm.put(ctx, 8, task)
        vm.put(task + OFF["pid"], 4, pid)
        vm.put(task + OFF["tgid"], 4, tgid)
        vm.put(task + OFF["group_leader"], 8, task if leader is None else leader)
        vm.put(task + OFF["start"], 8, self.TICKS * bpflsm.NSEC_PER_TICK + 5)
        self.assertEqual(vm.run(bpflsm.sec_tree_free_program(OFF, MAPS), ctx), "allow", "no niega nada")
        return vm.tables["left"]

    def test_the_registered_gate(self):
        self.assertEqual(self.free(self.GATE, self.GATE), self.left(at=5000 * SEC))

    def test_not_a_thread_nor_a_task_never_born(self):
        self.assertEqual(self.free(self.GATE + 1, self.GATE), {}, "un hilo")
        self.assertEqual(self.free(self.GATE, self.GATE, leader=0x9000), {}, "P2: copia del gate que no nació")

    def test_only_the_gate(self):
        for role in (bpflsm.ROLE_GUARD, bpflsm.ROLE_RELAY):
            self.assertEqual(self.free(self.GATE, self.GATE, role=role), {}, role)
        self.assertEqual(self.free(self.OUTSIDER, self.OUTSIDER, registered=False), {})

    def test_it_is_in_the_set_and_optional(self):
        progs = {p[0]: p for p in bpflsm.SEC_PROGRAMS}
        self.assertIs(progs["tree_free"][2], bpflsm.sec_tree_free_program)
        self.assertEqual(progs["tree_free"][1], "l_tree_free")
        self.assertEqual(bpflsm.SEC_HOOKS["tree_free"], "bpf_lsm_task_free")
        self.assertIn("tree_free", bpflsm.SEC_OPTIONAL_HOOKS)
        self.assertIn("l_tree_free", bpflsm.SEC_LINKS)


class WhenTheGateIsDown(_Task, unittest.TestCase):
    """_tree_gate_down: con el gate o el relevo del conjunto vivos, a la regla del programa; sin ellos, se fue con permiso
    → abre; murió hace menos de TREE_LEFT_HOLD_NS → niega; si no (o sin hora apuntada) → abre (D1)."""
    NOW = 10_000 * SEC

    def run_down(self, gate="alive", relay=False, **left):
        gate_key = bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS)
        rel_key = bpflsm.who_key(self.RELAY, bpflsm.ROLE_RELAY, self.TICKS)
        tables = {"who": {}, "gone": {}, "lead": {struct.pack("<I", bpflsm.LEAD_GATE): gate_key},
                  "left": self.left(**left)}
        if gate in ("alive", "dead"):
            tables["who"][gate_key] = struct.pack("<I", 1)
        if gate == "dead":
            tables["gone"][gate_key] = struct.pack("<Q", 1)
        if relay:
            tables["who"][rel_key] = struct.pack("<I", 1)
            tables["lead"][struct.pack("<I", bpflsm.LEAD_RELAY)] = rel_key
        vm = self.kernel(self.OUTSIDER, tables, now=self.NOW)
        got = vm.run(_verdicts(bpflsm._tree_gate_down(MAPS, "deny", "allow")), 0x1000)
        return {"exit 7": "rule"}.get(got, got)

    def test_with_the_gate_or_the_relay_alive_the_rule_decides(self):
        self.assertEqual(self.run_down(), "rule")
        self.assertEqual(self.run_down(at=self.NOW - SEC), "rule", "una hora vieja no cuenta con él vivo")
        self.assertEqual(self.run_down(gate="dead", relay=True), "rule", "el relevo de una actualización")

    def test_after_a_crash_it_denies_for_a_while(self):
        self.assertEqual(self.run_down(gate="dead", at=self.NOW - 10 * SEC), "deny")
        self.assertEqual(self.run_down(gate="unregistered", at=self.NOW - 10 * SEC), "deny", "fuera de `who`")
        self.assertEqual(self.run_down(gate="dead", at=self.NOW - 119 * SEC), "deny")
        self.assertEqual(self.run_down(gate="dead", at=self.NOW - 121 * SEC), "allow")
        self.assertEqual(self.run_down(gate="dead", at=self.NOW - 3600 * SEC), "allow")

    def test_a_permitted_exit_opens_at_once(self):
        self.assertEqual(self.run_down(gate="dead", at=self.NOW - SEC, permit=1), "allow")
        self.assertEqual(self.run_down(gate="dead", at=self.NOW - SEC, permit=0), "deny", "un permiso a 0 no es permiso")

    def test_without_a_time_noted_it_opens(self):
        """Un conjunto de antes de los árboles (o un núcleo sin task_free): sin hora apuntada, como antes."""
        self.assertEqual(self.run_down(gate="dead"), "allow")


class WhoAlwaysPasses(_Task, unittest.TestCase):
    """_tree_rule con el gate vivo: el gate, el guardián o el relevo registrados; la ventana de una cuenta abierta; o la transacción
    verificada del paquete: current o uno de sus antecesores (por real_parent, hasta TREE_TX_DEPTH) en `tx`."""
    NOW = 10_000 * SEC

    def trusted(self, pid, who=(), window=None, tx=(), chain=()):
        lead = bpflsm.who_key(99, bpflsm.ROLE_GATE, self.TICKS)        # un gate vivo
        tables = {"who": {**self.who(*who), lead: struct.pack("<I", 1)}, "gone": {},
                  "lead": {struct.pack("<I", bpflsm.LEAD_GATE): lead},
                  "left": self.left(window=window) if window is not None else {},
                  "tx": {bpflsm.who_key(tgid, 0, ticks): struct.pack("<I", 1) for tgid, ticks in tx}}
        vm = self.kernel(pid, tables, now=self.NOW, chain=chain)
        got = vm.run(_verdicts(bpflsm._tree_rule(OFF, MAPS, "deny", "allow")), 0x1000)
        return {"exit 7": "no", "allow": "yes"}.get(got, got)

    def test_the_registered(self):
        for role in (bpflsm.ROLE_GATE, bpflsm.ROLE_GUARD, bpflsm.ROLE_RELAY):
            self.assertEqual(self.trusted(self.GATE, who=[(self.GATE, role)]), "yes", role)
        self.assertEqual(self.trusted(self.OUTSIDER, who=[(self.GATE, bpflsm.ROLE_GATE)]), "no")

    def test_the_window_of_an_account(self):
        self.assertEqual(self.trusted(self.OUTSIDER, window=self.NOW + SEC), "yes")
        self.assertEqual(self.trusted(self.OUTSIDER, window=self.NOW - SEC), "no", "cerrada")
        self.assertEqual(self.trusted(self.OUTSIDER, window=self.NOW), "no", "justo al cerrarse")

    def test_the_package_transaction_and_what_it_runs(self):
        dpkg = (5000, 111)
        self.assertEqual(self.trusted(5000, tx=[(5000, self.TICKS)]), "yes", "el mismo proceso")
        chain = [(4000, 50), dpkg, (1, 1)]
        self.assertEqual(self.trusted(self.OUTSIDER, tx=[dpkg], chain=chain), "yes", "un hijo de la transacción")
        self.assertEqual(self.trusted(self.OUTSIDER, tx=[(5000, 112)], chain=chain), "no", "otro proceso con su pid")
        self.assertEqual(self.trusted(self.OUTSIDER, chain=chain), "no", "sin transacción")

    def test_up_to_its_depth_and_no_further(self):
        top = bpflsm.TREE_TX_DEPTH - 1          # current cuenta como el primero
        chain = [(3000 + i, 10 + i) for i in range(top)] + [(1, 1)]
        self.assertEqual(self.trusted(self.OUTSIDER, tx=[chain[top - 1]], chain=chain), "yes", "el último que mira")
        chain = [(3000 + i, 10 + i) for i in range(top + 1)] + [(1, 1)]
        self.assertEqual(self.trusted(self.OUTSIDER, tx=[chain[top]], chain=chain), "no", "uno más arriba")

    def test_it_ends_at_init(self):
        self.assertEqual(self.trusted(self.OUTSIDER, chain=[]), "no", "su padre es él mismo")


class TheRegisteredPassInAnyOrder(_Task, unittest.TestCase):
    """_tree_rule: quién está registrado se mira antes que si vive el gate. En un relevo (el gate de antes se fue y el
    que llega aún no está en `lead`), el guardián y el gate registrados trabajan; los demás siguen fuera."""
    NOW = 10_000 * SEC

    def rule(self, pid, who=(), lead=None, dead=True, start=None, **left):
        gate = bpflsm.who_key(self.GATE, bpflsm.ROLE_GATE, self.TICKS)
        tables = {"who": self.who(*who), "tx": {}, "left": self.left(**{"at": self.NOW - 10 * SEC, **left}),
                  "lead": {struct.pack("<I", bpflsm.LEAD_GATE): lead or gate},
                  "gone": {gate: struct.pack("<Q", 1)} if dead else {}}
        if start is not None:                        # el mismo tgid, de otro arranque
            tables["who"] = {bpflsm.who_key(t, r, start): struct.pack("<I", 1) for t, r in who}
        vm = self.kernel(pid, tables, now=self.NOW)
        return {"exit 7": "rule"}.get(got := vm.run(_verdicts(bpflsm._tree_rule(OFF, MAPS, "deny", "allow")), 0x1000), got)

    def test_the_guardian_holds_the_set_without_a_gate(self):
        guard = [(self.OUTSIDER, bpflsm.ROLE_GUARD)]
        self.assertEqual(self.rule(self.OUTSIDER, who=guard), "allow")
        self.assertEqual(self.rule(self.OUTSIDER, who=guard, start=self.TICKS + 1), "deny", "otro proceso con su pid")

    def test_the_gate_that_arrives_before_it_leads(self):
        self.assertEqual(self.rule(self.OUTSIDER, who=[(self.OUTSIDER, bpflsm.ROLE_GATE)]), "allow")

    def test_the_trees_stay_closed_to_the_others(self):
        guard = [(self.RELAY, bpflsm.ROLE_GUARD)]
        self.assertEqual(self.rule(self.OUTSIDER, who=guard), "deny")
        self.assertEqual(self.rule(self.OUTSIDER, who=guard, window=self.NOW + SEC), "deny", "ni con una ventana de antes")

    def test_every_tree_program_looks_at_who_before_the_gate(self):
        """Los de los árboles, todos en ese orden: darle la vuelta en uno niega al guardián mientras no hay gate."""
        from arx.modules import bpflsm_hist as h
        off, m, seen = h.DIGEST_OFF, h.DIGEST_MAPS, 0
        who = b"".join(i for i in bpflsm._sec_who(off, m["who"], (), "allow") if isinstance(i, bytes))
        lead = bpflsm.st_w(10, -44, bpflsm.LEAD_GATE) + bpflsm.ld_map_fd(1, m["lead"])
        for hook, _link, build, _n in bpflsm.SEC_PROGRAMS:
            if hook.startswith("tree_") and hook != "tree_free":
                code, seen = build(off, m), seen + 1
                self.assertLess(code.index(who), code.index(lead), hook)
        self.assertEqual(seen, 8)


class AnAuthorizationForOnce(_Task, unittest.TestCase):
    """_tree_name_key y _tree_allowed_once: la clave {proceso, directorio, nombre} que arma el programa es la de
    SecretGuard.allow_key; una autorización vigente se gasta al usarla; caducada, de otro proceso o de otro nombre, no
    vale."""
    NOW, AT, DIR, KDEV = 10_000 * SEC, -232, 777, 0x800003

    def program(self):
        return _verdicts([mov_reg(6, 1), ldx_dw(7, 6, 0), ldx_dw(8, 6, 8),
                          *bpflsm._sec_who(OFF, MAPS["who"], (bpflsm.ROLE_RELAY,), "deny"),   # [r10-12] ≠ 0
                          *bpflsm._tree_name_key(OFF, 7, 8, self.AT + 16),
                          *bpflsm._tree_allowed_once(OFF, MAPS, self.AT, "allow")])

    def unlink(self, name: bytes, allow=None, pid=None):
        vm = self.kernel(pid or self.OUTSIDER, {"allow": dict(allow or {})}, now=self.NOW)
        ctx, sb, dirinode, dentry, at = 0x1000, 0x4000, 0x20800, 0x30000, 0x50000
        vm.put(sb + OFF["s_dev"], 4, self.KDEV)
        vm.put(dirinode + OFF["i_ino"], 8, self.DIR)
        vm.put(dirinode + OFF["i_sb"], 8, sb)
        vm.put(dentry + OFF["d_name"] + OFF["qstr_name"], 8, at)
        for i, c in enumerate(name + b"\0"):
            vm.put(at + i, 1, c)
        vm.put(ctx, 8, dirinode)
        vm.put(ctx + 8, 8, dentry)
        got = vm.run(self.program(), ctx)
        return {"exit 7": "no", "allow": "yes"}.get(got, got), vm

    def key(self, name, pid=None, ticks=None):
        return bpflsm.SecretGuard.allow_key(pid or self.OUTSIDER, ticks or self.TICKS, self.DIR, self.KDEV, name)

    def test_the_key_of_the_program_is_the_one_of_the_gate(self):
        self.unlink(b"config.json")
        asked = [k for _n, name, k in self.calls if name == "allow"]
        self.assertEqual(asked, [self.key("config.json")])
        self.assertEqual(len(asked[0]), bpflsm.SEC_MAP_SPECS["allow"][0])

    def test_once_and_then_no_more(self):
        allow = {self.key("config.json"): struct.pack("<QQ", self.NOW + 5 * SEC, 0)}
        got, vm = self.unlink(b"config.json", allow)
        self.assertEqual(got, "yes")
        self.assertEqual(vm.tables["allow"], {}, "gastada")
        self.assertEqual(self.unlink(b"config.json", vm.tables["allow"])[0], "no")

    def test_expired_of_another_or_of_another_name(self):
        self.assertEqual(self.unlink(b"config.json", {self.key("config.json"): struct.pack("<QQ", self.NOW - 1, 0)})[0],
                         "no", "caducada")
        self.assertEqual(self.unlink(b"config.json", {self.key("config.json", ticks=self.TICKS + 1):
                                                      struct.pack("<QQ", self.NOW + SEC, 0)})[0], "no", "otro proceso")
        self.assertEqual(self.unlink(b"config.jso", {self.key("config.json"): struct.pack("<QQ", self.NOW + SEC, 0)})[0],
                         "no", "otro nombre")

    def test_the_longest_name_and_one_longer(self):
        name = b"n" * (bpflsm.TREE_NAME_MAX - 2)
        self.assertEqual(self.unlink(name, {self.key(name): struct.pack("<QQ", self.NOW + SEC, 0)})[0], "yes")
        with self.assertRaises(ValueError):
            self.key(b"n" * (bpflsm.TREE_NAME_MAX - 1))       # nunca se autoriza uno que el programa ve cortado
        longer = b"n" * (bpflsm.TREE_NAME_MAX + 5)
        self.assertEqual(self.unlink(longer, {self.key(name): struct.pack("<QQ", self.NOW + SEC, 0)})[0], "no",
                         "el programa lo ve cortado, y ningún autorizado llega a ese largo")


class _Maps:
    """Los mapas del conjunto en memoria: map_update/map_delete/map_items/map_create sobre diccionarios."""

    def maps(self):
        self.store: dict[int, dict] = {}
        self.made: list = []

        def update(fd, k, v):
            self.store.setdefault(fd, {})[bytes(k)] = bytes(v)

        def delete(fd, k):
            if self.store.setdefault(fd, {}).pop(bytes(k), None) is None:
                raise bpflsm.BpfError(errno.ENOENT, "ENOENT")

        def items(fd, ks, vs, limit=0):
            return dict(self.store.get(fd, {}))

        def create(ks, vs, n, kname, kind=bpflsm.BPF_MAP_TYPE_HASH, flags=0):
            self.made.append((kname, kind, flags))
            return 500 + len(self.made)

        ps = [mock.patch.object(bpflsm, "map_update", update), mock.patch.object(bpflsm, "map_delete", delete),
              mock.patch.object(bpflsm, "map_items", items), mock.patch.object(bpflsm, "map_create", create)]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def guard(names=bpflsm.TREE_MAPS + ("ids", "who"), base=40, path="/sys/fs/bpf/arx-sec-5"):
        fds = {n: base + i for i, n in enumerate(names)}
        g = bpflsm.SecretGuard(path, fds, {n: 900 + base + i for i, n in enumerate(names)}, True)
        g.who = set()
        return g


class WhatTheGateWritesForTheTrees(_Maps, unittest.TestCase):
    def setUp(self):
        self.maps()

    def test_roots_in_one_record_and_never_one_left_out(self):
        g = self.guard()
        roots = [(11, 0x800003, bpflsm.TREE_ROOT), (12, 0x800003, bpflsm.TREE_UNITS), (13, 7, bpflsm.TREE_TMP)]
        self.assertTrue(g.set_roots(roots))
        val = self.store[g.fds["roots"]][struct.pack("<I", 0)]
        self.assertEqual(len(val), bpflsm.TREE_ROOT_SIZE * bpflsm.TREE_MAX_ROOTS)
        self.assertEqual([struct.unpack_from("<QII", val, 16 * i) for i in range(4)], roots + [(0, 0, 0)],
                         "lo libre, con clase 0")
        with self.assertRaises(ValueError):
            g.set_roots([(i, 1, 1) for i in range(bpflsm.TREE_MAX_ROOTS + 1)])
        self.assertEqual(self.store[g.fds["roots"]][struct.pack("<I", 0)], val, "y no cambia nada")

    def test_a_set_without_the_maps_says_so(self):
        g = self.guard(names=("ids", "who"))
        self.assertFalse(g.set_roots([]))
        self.assertFalse(g.leave_mark())
        self.assertFalse(g.window_until(5))
        self.assertFalse(g.set_tx([(1, 2)]))
        self.assertFalse(g.set_code({}))
        self.assertFalse(g.allow_once(1, 2, 3, 4, "x", 5))
        self.assertEqual(g.allow_expire(10), 0)
        self.assertFalse(g.set_store({}))
        self.assertFalse(g.add_code(b"x" * 24, bpflsm.CODE_OWN))

    def test_the_mark_of_a_permitted_exit_and_the_new_gate(self):
        g = self.guard()
        left = self.store.setdefault(g.fds["left"], {})
        left[struct.pack("<I", bpflsm.LEFT_AT)] = struct.pack("<Q", 77)
        g.leave_mark(True)
        self.assertEqual(left[struct.pack("<I", bpflsm.LEFT_PERMIT)], struct.pack("<Q", 1))
        g.left_clear()
        self.assertNotIn(struct.pack("<I", bpflsm.LEFT_PERMIT), left, "sin el permiso del de antes")
        self.assertEqual(left[struct.pack("<I", bpflsm.LEFT_AT)], struct.pack("<Q", 77),
                         "la hora se queda: quitarla con `lead` aún en el de antes abriría los árboles")
        self.assertTrue(g.left_clear(), "y otra vez, sin nada que quitar")

    def test_the_window(self):
        g = self.guard()
        g.window_until(123)
        self.assertEqual(self.store[g.fds["left"]][struct.pack("<I", bpflsm.LEFT_WINDOW)], struct.pack("<Q", 123))
        g.window_until(None)
        self.assertNotIn(struct.pack("<I", bpflsm.LEFT_WINDOW), self.store[g.fds["left"]])

    def test_store_keys_exact_and_prefix(self):
        k = bpflsm.SecretGuard.store_key("secrets.json")
        self.assertEqual(len(k), bpflsm.SEC_MAP_SPECS["store"][0])
        self.assertEqual(struct.unpack_from("<I", k)[0], (bpflsm.TREE_NAME_MAX // 2) * 8, "exacto: todos los bits")
        self.assertEqual(struct.unpack_from("<I", bpflsm.SecretGuard.store_key("tmp-", prefix=True))[0], 32)
        with self.assertRaises(ValueError):
            bpflsm.SecretGuard.store_key("x" * (bpflsm.TREE_NAME_MAX // 2 + 1))

    @staticmethod
    def codes(*inos):
        return {bpflsm.file_key(i, 2, 3): bpflsm.CODE_OWN for i in inos}

    def orders(self):
        """Lo que se pone y se quita, en su orden."""
        order, put, drop = [], bpflsm.map_update, bpflsm.map_delete
        return order, mock.patch.multiple(
            bpflsm, map_update=lambda fd, k, v: (order.append(("put", bytes(k))), put(fd, k, v))[1],
            map_delete=lambda fd, k: (order.append(("drop", bytes(k))), drop(fd, k))[1])

    def test_exactly_what_is_asked_new_before_old_goes(self):
        g = self.guard()
        g.set_code(self.codes(1, 2))
        order, watch = self.orders()
        with watch:
            g.set_code(self.codes(2, 3))
        self.assertEqual([o for o, _k in order], ["put", "drop"], "lo nuevo entra antes de que salga lo de más")
        self.assertEqual(set(self.store[g.fds["code"]]), set(self.codes(2, 3)))
        with self.assertRaises(OSError) as got:
            g.set_code(self.codes(*range(bpflsm.TREE_MAX_CODE + 1)))
        self.assertEqual(got.exception.errno, errno.ENOSPC)
        self.assertEqual(len(self.store[g.fds["code"]]), 2, "si no cabe, no cambia nada")

    def test_old_and_new_that_do_not_fit_together(self):
        """Con el mapa casi lleno sale antes solo lo que estorba, y lo que está en los dos no falta en ningún momento."""
        g = self.guard()
        with mock.patch.object(bpflsm, "TREE_MAX_CODE", 5):
            g.set_code(self.codes(1, 2, 3, 4, 5))
            order, watch = self.orders()
            with watch:
                g.set_code(self.codes(1, 2, 6, 7))
        self.assertEqual([o for o, _k in order], ["drop", "drop", "put", "put", "drop"])
        self.assertFalse({k for o, k in order if o == "drop"} & set(self.codes(1, 2)), "lo que sigue no sale")
        self.assertEqual(set(self.store[g.fds["code"]]), set(self.codes(1, 2, 6, 7)))

    def test_one_more_without_touching_the_rest(self):
        g = self.guard()
        g.set_code(self.codes(1))
        self.assertTrue(g.add_code(bpflsm.file_key(9, 2, 3), bpflsm.CODE_OWN))
        self.assertEqual(set(self.store[g.fds["code"]]), set(self.codes(1, 9)))

    def test_authorizations_once_and_their_expiry(self):
        g = self.guard()
        g.allow_once(10, 20, 30, 40, "a", 100)
        g.allow_once(10, 20, 30, 40, "b", 300)
        self.assertEqual(g.allow_expire(200), 1)
        self.assertEqual(list(self.store[g.fds["allow"]]), [g.allow_key(10, 20, 30, 40, "b")])
        g.allow_drop(10, 20, 30, 40, "b")
        g.allow_drop(10, 20, 30, 40, "b")
        self.assertEqual(self.store[g.fds["allow"]], {})

    def test_the_transaction(self):
        g = self.guard()
        g.set_tx([(5000, 111)])
        self.assertEqual(list(self.store[g.fds["tx"]]), [bpflsm.who_key(5000, 0, 111)])
        g.set_tx([(6000, 222)])
        self.assertEqual(list(self.store[g.fds["tx"]]), [bpflsm.who_key(6000, 0, 222)], "solo la de ahora")
        g.set_tx([])
        self.assertEqual(self.store[g.fds["tx"]], {})

    def test_what_moves_to_another_set(self):
        old, new = self.guard(), self.guard(base=80, path="/sys/fs/bpf/arx-sec-6")
        old.set_roots([(1, 2, bpflsm.TREE_ROOT)])
        old.set_store({("secrets.json", False): 1})
        old.set_tx([(5, 6)])
        old.set_code({bpflsm.file_key(1, 2, 3): bpflsm.CODE_OWN})
        old.allow_once(1, 2, 3, 4, "x", 99)
        old.window_until(500)
        old.leave_mark(True)
        self.store[old.fds["left"]][struct.pack("<I", bpflsm.LEFT_AT)] = struct.pack("<Q", 3)
        order = []
        real = bpflsm.map_update
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: (order.append(fd), real(fd, k, v))):
            new.carry_trees(old)
        for name in ("roots", "store", "code", "tx", "allow"):
            self.assertEqual(self.store[new.fds[name]], self.store[old.fds[name]], name)
        self.assertEqual(self.store[new.fds["left"]], {struct.pack("<I", bpflsm.LEFT_WINDOW): struct.pack("<Q", 500)},
                         "la ventana sí; ni la muerte ni el permiso del de antes")
        self.assertEqual(order[-1], new.fds["roots"], "las raíces, lo último")
        self.guard(names=()).carry_trees(old)                 # sin sus mapas, nada
        new.carry_trees(self.guard(names=()))


class TheMapsOfTheTreesInTheSet(_Maps, unittest.TestCase):
    def setUp(self):
        self.maps()

    def test_their_kind_and_who_writes_them(self):
        for name in bpflsm.TREE_MAPS:
            bpflsm.sec_map_create(name)
        got = {k.decode(): (kind, flags) for k, kind, flags in self.made}
        self.assertEqual(got["arx_sec_roots"], (bpflsm.BPF_MAP_TYPE_ARRAY, bpflsm.BPF_F_RDONLY_PROG))
        self.assertEqual(got["arx_sec_store"],
                         (bpflsm.BPF_MAP_TYPE_LPM_TRIE, bpflsm.BPF_F_NO_PREALLOC | bpflsm.BPF_F_RDONLY_PROG))
        self.assertEqual(got["arx_sec_tx"], (bpflsm.BPF_MAP_TYPE_HASH, bpflsm.BPF_F_RDONLY_PROG))
        for k in ("arx_sec_left", "arx_sec_allow"):
            self.assertEqual(got[k], (bpflsm.BPF_MAP_TYPE_HASH, 0), f"{k}: lo escribe un programa")
        self.assertIn("left", bpflsm.SEC_ANY_FD, "ni para leer sin estar registrado")
        self.assertLessEqual(set(bpflsm.TREE_MAPS), set(bpflsm.SEC_OPTIONAL))
        self.assertEqual(bpflsm.SEC_NEW_MAPS[bpflsm.TREE_SCHEMA], bpflsm.TREE_MAPS, "los trae su esquema al subir")
        self.assertLess(bpflsm.TREE_SCHEMA, bpflsm.TREE_WHO_SCHEMA)
        self.assertLessEqual(bpflsm.TREE_WHO_SCHEMA, bpflsm.SET_SCHEMA)

    def test_names_for_the_kernel(self):
        for name in bpflsm.TREE_MAPS:
            self.assertLessEqual(len(bpflsm.SEC_MAP_SPECS[name][3]), 15, name)
        self.assertLessEqual(bpflsm.SEC_MAP_SPECS["store"][0] - 4, 256, "los datos de una clave de LPM_TRIE")

    def test_without_them_the_set_is_made_and_their_programs_are_not_loaded(self):
        """los árboles nunca dejan sin guardar los secretos: un núcleo que no da alguno de sus mapas, conjunto sin los árboles."""
        loaded = []

        def create(ks, vs, n, kname, kind=bpflsm.BPF_MAP_TYPE_HASH, flags=0):
            if kind == bpflsm.BPF_MAP_TYPE_LPM_TRIE:
                raise bpflsm.BpfError(errno.EINVAL, "EINVAL")
            self.made.append(kname)
            return 500 + len(self.made)

        def load(code, btf, kname, **kw):
            if not kw:                                         # con ellos, el de sysctlguard.reference
                loaded.append(kname)
            return 7, ""

        off = {k: 1 + i for i, k in enumerate(("group_leader", "start", "f_inode", "i_ino", "i_sb", "s_dev",
                                                "d_inode", "mnt_sb", "map_id", "i_generation", "tgid", "pid",
                                                "s_magic", "d_name", "qstr_name", "p_dentry", "d_parent",
                                                "real_parent", "p_type", "p_len", "p_insns", "p_aux", "a_id",
                                                "a_dst"))}
        off.update({h: 1 for h in bpflsm.SEC_HOOKS})
        off.update(dict.fromkeys((*coreguard.HOOKS, "switch", "claim")))        # este núcleo no da lo de los de coreguard
        with mock.patch.object(bpflsm, "map_create", create), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": fd}), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "BTF", lambda raw: None), \
                mock.patch.object(hookmode, "mode", lambda: hookmode.LSM), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "seed_tries", lambda fd: None), \
                mock.patch.object(bpflsm, "prog_load", load), \
                mock.patch.object(bpflsm, "attach", lambda pfd: 8):
            g = bpflsm.SecretGuard.create((1, 2), pin=False)
        self.assertNotIn("store", g.fds)
        self.assertNotIn(b"arx_tree_free", loaded)
        self.assertIn(b"arx_sec_open", loaded)
        self.assertFalse(bpflsm.tree_ready(g.fds))
        self.assertTrue(bpflsm.tree_ready({n: 1 for n in bpflsm.TREE_MAPS}))


class TheGateKeepsTheTreesInStep(unittest.TestCase):
    """Keeper._tree_sync, tras set_who: sin el permiso del gate anterior, la ventana en el reloj del núcleo (calculada una
    vez), las autorizaciones caducadas fuera y las raíces lo último; todo otra vez con un conjunto nuevo."""

    def setUp(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.unlocked_until = 0.0
        k._event = mock.Mock()
        self.k = k
        self.sec = self.new_sec()
        k.sec = self.sec
        self.roots = [(1, 2, bpflsm.TREE_ROOT)]
        p = mock.patch.object(selfprotect, "tree_roots", lambda: list(self.roots))
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def new_sec():
        sec = mock.Mock()
        sec.fds = {"left": 1}
        sec.set_roots.return_value = True
        return sec

    def open_window(self, secs, boot):
        self.k.__dict__["_unlock_boot"] = boot + secs         # como lo deja _window_set

    def sync(self, wall=1000.0, mono=50 * SEC, boot=100.0):
        with mock.patch.object(selfprotect.time, "time", lambda: wall), \
                mock.patch.object(obstime, "boot_now", lambda: boot), \
                mock.patch.object(selfprotect.time, "monotonic_ns", lambda: mono):
            self.k._tree_sync()

    def test_the_first_time_and_then_only_what_changes(self):
        self.sync()
        names = [c[0] for c in self.sec.method_calls]
        self.assertEqual(names, ["left_clear", "window_until", "allow_expire", "set_roots"], "las raíces, lo último")
        self.sec.reset_mock()
        self.sync()
        self.assertEqual(self.sec.method_calls, [], "en reposo, nada")
        self.sync(mono=50 * SEC + selfprotect.TREE_ALLOW_NS)
        self.assertEqual([c[0] for c in self.sec.method_calls], ["allow_expire"], "las de otro conjunto, ya caducadas")
        self.sync(mono=900 * SEC)
        self.assertEqual(len(self.sec.method_calls), 1, "una vez")
        self.k.__dict__["_tree_put"]["allow"] = 950 * SEC       # como lo deja _tree_remove al autorizar
        self.sync(mono=949 * SEC)
        self.assertEqual(len(self.sec.method_calls), 1, "aún vale")
        self.sync(mono=950 * SEC)
        self.assertEqual([c[0] for c in self.sec.method_calls], ["allow_expire"] * 2)
        self.roots.append((3, 4, bpflsm.TREE_UNITS))
        self.sync()
        self.sec.set_roots.assert_called_once_with(self.roots)

    def test_the_window_is_counted_once_in_the_kernels_clock(self):
        self.open_window(600.0, boot=100.0)
        self.sync(mono=50 * SEC, boot=100.0)
        self.sec.window_until.assert_called_with(50 * SEC + 600 * SEC)
        self.sec.reset_mock()
        self.sync(wall=400.0, mono=60 * SEC, boot=110.0)      # el reloj de pared, 10 min atrás o adelante: igual
        self.sync(wall=1700.0, mono=70 * SEC, boot=120.0)
        self.sec.window_until.assert_not_called()
        self.sync(mono=660 * SEC, boot=710.0)                 # acabó
        self.sec.window_until.assert_called_once_with(None)
        self.open_window(200.0, boot=720.0)                   # una ventana nueva
        self.sync(mono=670 * SEC, boot=720.0)
        self.sec.window_until.assert_called_with(670 * SEC + 200 * SEC)

    def test_a_new_set_gets_everything_again(self):
        self.open_window(600.0, boot=100.0)
        self.sync()
        other = self.new_sec()
        self.k.sec = other
        self.sync()
        self.assertEqual([c[0] for c in other.method_calls], ["left_clear", "window_until", "allow_expire", "set_roots"])

    def test_a_set_without_the_trees_or_errors(self):
        self.sec.fds = {}
        self.sync()
        self.assertEqual(self.sec.method_calls, [])
        self.sec.fds = {"left": 1}
        self.sec.left_clear.side_effect = OSError(errno.EPERM, "EPERM")
        self.sync()
        self.sync()
        self.assertEqual([c[0] for c in self.sec.method_calls], ["left_clear", "left_clear"], "se reintenta")

    def test_it_runs_after_the_gate_is_in_who(self):
        """_sync_secrets: _tree_sync va después de set_who (con `lead` ya en este gate) y de subir el conjunto."""
        import inspect
        src = inspect.getsource(selfprotect.Keeper._sync_secrets)
        self.assertLess(src.index("self.sec.set_who(want)"), src.index("self._tree_sync()"))
        self.assertLess(src.index("self._mend_set(unheld"), src.index("self._tree_sync()"))


class APermittedExitOpensTheTrees(unittest.TestCase):
    def leave(self, reason):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._leave_to_guard = lambda sec: None
        k._totp_handed_back = lambda: False
        k._me = lambda: (1, 2)
        sec = mock.Mock()
        k._leave_held(sec, reason)
        return sec.leave_mark.call_args_list

    def test_only_the_permitted_ones(self):
        for reason in ("off", "remove", "window", "package"):
            self.assertEqual(self.leave(reason), [mock.call(True)], reason)
        self.assertEqual(self.leave(None), [], "una caída no")
        self.assertEqual(self.leave("crash"), [])


class RegisteredBeforeItHooks(unittest.TestCase):
    """Quien hace el conjunto se registra en él (who y lead) antes de cargar y enganchar un solo programa: al revés, lo
    primero que se le niega es lo suyo."""

    def test_who_and_lead_go_first(self):
        order, fds = [], {}

        def made(key):
            fds[key] = 500 + len(fds)
            return fds[key]
        off = {k: 1 for k in (*bpflsm.SEC_HOOKS,)}
        me = bpflsm.who_key(1, bpflsm.ROLE_GATE, 2)
        programs = [(h, l, lambda off, m: b"", k) for h, l, _b, k in bpflsm.SEC_PROGRAMS]
        with mock.patch.object(bpflsm, "sec_map_create", made), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": fd}), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "BTF", lambda raw: None), \
                mock.patch.object(hookmode, "mode", lambda: hookmode.LSM), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "seed_tries", lambda fd: None), \
                mock.patch.object(bpflsm, "SEC_PROGRAMS", programs), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v, *a: order.append((fd, k, v))), \
                mock.patch.object(bpflsm, "prog_load", lambda *a, **kw: order.append("load") or (7, "")), \
                mock.patch.object(bpflsm, "attach", lambda pfd: order.append("attach") or 8):
            bpflsm.SecretGuard.create((1, 2), pin=False)
        first = order.index("load")
        self.assertLess(first, order.index("attach"))
        self.assertIn((fds["who"], me, struct.pack("<I", 1)), order[:first])
        self.assertIn((fds["lead"], struct.pack("<I", bpflsm.LEAD_GATE), me), order[:first])


class WhoIsRegisteredStays(unittest.TestCase):
    """_sync_secrets: si systemd no dice ahora cuál es el guardián, el que ya consta sigue mientras sea el mismo proceso."""
    GATE, GUARD = (1, bpflsm.ROLE_GATE, 2), (55, bpflsm.ROLE_GUARD, 66)

    def sync(self, live, alive):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = mock.Mock(pinned=True, unheld={}, schema=bpflsm.SET_SCHEMA, created=False, who={self.GATE, self.GUARD})
        k.sec_state, k.totp_inode, k.totp_wait = "kernel", None, False
        for name in ("_sight_check", "_note_guard", "_tree_sync", "_sync_extra", "_kernel_record"):
            setattr(k, name, lambda *a: None)
        k._me, k._live_guard = lambda: (1, 2), lambda: live
        with mock.patch.object(selfprotect, "_stat", lambda pid: alive.get(pid)):
            k._sync_secrets()
        return k.sec.set_who.call_args[0][0]

    def test_it_stays_while_it_is_the_same(self):
        self.assertEqual(self.sync(None, {55: (1, 66)}), {self.GATE, self.GUARD})
        self.assertEqual(self.sync(None, {55: (1, 67)}), {self.GATE}, "otro proceso con su pid")
        self.assertEqual(self.sync(None, {}), {self.GATE})
        other = (77, bpflsm.ROLE_GUARD, 88)
        self.assertEqual(self.sync(other, {55: (1, 66), 77: (1, 88)}), {self.GATE, other}, "systemd dice cuál es")


class TheGateWaitsToBeRegistered(unittest.TestCase):
    """Un gate recién arrancado, con el conjunto del anterior aún sin pasárselo: lo que solo escribe él espera (en memoria,
    dicho si es de lo que no se puede perder) y se escribe en cuanto está registrado. Con tope."""

    def setUp(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.started_mono = selfprotect.time.monotonic()
        k.sec, k._me = None, lambda: (1, 2)
        k._auth_digest, k._auth_loaded = lambda: "x", "x"
        k._auth_unsaved = mock.Mock()
        self.k, self.shut = k, True
        for obj, name, new in ((selfprotect, "_secret_sets_quiet", lambda: ["/sys/fs/bpf/arx-sec-1"]),
                               (bpflsm, "trees_closed_to", lambda p, me: self.shut and me == (1, 2))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_it_is_not_even_tried(self):
        with mock.patch.object(selfprotect.config, "write_json") as wrote:
            self.assertFalse(self.k._persist_auth())
            self.assertFalse(self.k._persist_auth(loose=True))
        wrote.assert_not_called()
        self.assertTrue(self.k._auth_dirty and self.k._auth_later)
        self.k._auth_unsaved.assert_not_called()             # lo mismo que leyó: nada que perder

    def test_what_cannot_be_lost_leaves_its_mark(self):
        self.k._auth_digest = lambda: "y"
        self.assertFalse(self.k._persist_auth(loose=True))
        self.k._auth_unsaved.assert_not_called()
        self.assertFalse(self.k._persist_auth(now=True))
        self.assertEqual(self.k._auth_unsaved.call_args[0][0].errno, errno.EPERM)

    def test_what_it_tidies_while_starting_is_not_an_episode(self):
        """Lo que pone al día al arrancar lo rehace igual el gate siguiente: ni mientras arranca ni después se toma por
        algo sin guardar; lo que cambie luego, sí."""
        self.k._auth_digest, self.k._starting = lambda: "tidied", True
        self.assertFalse(self.k._persist_auth(now=True))
        self.k._starting, self.k._auth_started = False, "tidied"
        self.assertFalse(self.k._persist_auth(now=True))
        self.k._auth_unsaved.assert_not_called()
        self.assertTrue(self.k._auth_dirty and self.k._auth_later)
        self.k._auth_digest = lambda: "a used code"
        self.assertFalse(self.k._persist_auth(now=True))
        self.k._auth_unsaved.assert_called_once()

    def test_a_new_gate_says_when_it_has_started(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}):
            k = selfprotect.Keeper({})
        self.assertIs(k._starting, False)
        self.assertEqual(k._auth_started, k._auth_digest())

    def test_it_waits_from_the_first_thing_it_does(self):
        """Lo que pone al día del estado mientras arranca (Keeper.__init__) ya espera: con los árboles cerrados a este
        gate no se intenta escribir nada, y queda para cuando esté registrado."""
        seen, load = [], selfprotect.Keeper._load_auth

        def loading(k, *a):
            seen.append((k._trees_shut(), k._persist_auth()))
            return load(k, *a)
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}), \
                mock.patch.object(selfprotect.Keeper, "_me", lambda k: (1, 2)), \
                mock.patch.object(selfprotect.Keeper, "_load_auth", loading):
            k = selfprotect.Keeper({})
            self.assertEqual((seen, [n for n in os.listdir(d) if n == "gate-auth.json"]), ([(True, False)], []))
        self.assertTrue(k._auth_later)

    def test_its_mark_waits_out_of_the_trees(self):
        """Con los árboles cerrados a este gate, la marca de /run y ninguna en el disco; abiertos, las dos."""
        k = self.k
        k.auth_unsaved, k._auth_snapshot, k._kernel_record = {"since": 1.0, "why": "EPERM"}, dict, lambda: None
        with tempfile.TemporaryDirectory() as d:
            run, disk = (os.path.join(d, n, "gate-unsaved") for n in ("run", "state"))
            os.mkdir(os.path.dirname(disk))
            with mock.patch.object(selfprotect, "_unsaved_paths", lambda: (run, disk)):
                k._write_unsaved_mark()
                self.assertEqual((os.path.exists(run), os.path.exists(disk)), (True, False))
                self.assertTrue(k._unsaved_marked and k._mark_sig)
                self.shut = False
                k._write_unsaved_mark()
                self.assertTrue(os.path.exists(disk))

    def test_what_replaces_a_file_of_the_trees_waits_too(self):
        """Todo lo que el gate pone encima de un fichero de esos árboles (config): sin registrar ni se intenta (nada en el
        disco) y quien lo escribe lo repite; registrado, se escribe. Lo de fuera de los árboles, siempre."""
        from arx import config
        self.addCleanup(config.hold_writes, None)
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"ARX_STATE_DIR": d + "/s", "ARX_CONFIG_DIR": d + "/c"}):
            paths = [os.path.join(d, n, "x.json") for n in ("s", "c", "run")]
            for p in paths:
                os.mkdir(os.path.dirname(p))
                config.write_json(p, {"n": 0})
            config.hold_writes(self.k._trees_shut)
            before = [sorted(os.listdir(os.path.dirname(p))) for p in paths]
            for p in paths[:2]:
                for write in (lambda: config.write_json(p, {"n": 1}), lambda: config.write_file(p, "1"),
                              lambda: config.writing(p).__enter__()):
                    self.assertRaises(config.NotYet, write)
                self.assertEqual(config.read_json(p, None), {"n": 0})
            config.write_json(paths[2], {"n": 1})
            self.assertEqual([sorted(os.listdir(os.path.dirname(p))) for p in paths], before)
            self.assertEqual(config.read_json(paths[2], None), {"n": 1})
            self.shut = False
            for p in paths[:2]:
                config.write_json(p, {"n": 1})
                self.assertEqual(config.read_json(p, None), {"n": 1})

    def test_the_writer_repeats_it_without_calling_it_a_failure(self):
        from arx import config
        from arx.modules import gate
        w = gate._Writer(mock.Mock())
        w.status_at = float("inf")
        with mock.patch("builtins.print") as said:
            w.failed(config.NotYet(1, "not yet"))
            said.assert_not_called()
            self.assertLess(w.status_at, gate.time.monotonic() + gate.WRITER_RETRY_S + 1)
            w.failed(OSError(28, "full"))
            said.assert_called_once()

    def test_no_leave_is_given_before_the_programs_count_on_it(self):
        """Recién adoptado el conjunto, `lead` aún dice el gate anterior: la autorización no serviría, y se contesta «set»
        (la orden vuelve a pedirla)."""
        k = self.k
        k.sec, k._tree_allow = mock.Mock(), mock.Mock()
        k.sec.leads.return_value = False
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 5)):
            self.assertEqual(k._tree_let(9, "/etc/x"), "set")
        k._tree_allow.return_value.assert_not_called()

    def test_only_for_as_long_as_the_trees_can_be_closed(self):
        self.assertTrue(self.k._trees_shut())
        self.k.started_mono -= bpflsm.TREE_LEFT_HOLD_NS / 1e9 + 6
        self.assertFalse(self.k._trees_shut())

    def test_its_own_set_while_it_is_tried_without_it(self):
        """hand_set lo quita de `who` para probar el conjunto: también espera."""
        self.k.sec = mock.Mock(path="/sys/fs/bpf/arx-sec-1")
        self.assertTrue(self.k._trees_shut())

    def test_written_as_soon_as_it_is_registered(self):
        k = self.k
        k.sec = mock.Mock(pinned=True, unheld={}, schema=bpflsm.SET_SCHEMA, created=False, who=set(), path="/x")
        k.sec_state, k.totp_inode, k.totp_wait, k._auth_later, k._later_loose = "kernel", None, False, True, True
        for name in ("_sight_check", "_note_guard", "_tree_sync", "_sync_extra", "_kernel_record", "_live_guard"):
            setattr(k, name, lambda *a: None)
        k._persist_auth = mock.Mock(return_value=True)
        k._sync_secrets()
        k._persist_auth.assert_not_called()                  # sigue cerrado: otro conjunto aún no lo tiene
        self.shut = False
        k._sync_secrets()
        k._persist_auth.assert_called_once_with(loose=True)
        k._sync_secrets()
        k._persist_auth.assert_called_once()

    def test_what_waited_and_cannot_be_written_is_said_and_tried_again(self):
        """Abiertos los árboles, el disco lleno: se dice, y se repite hasta que entra. Con solo lo `loose` pendiente, se repite sin
        decirlo."""
        for loose, said in ((False, True), (True, False)):
            with self.subTest(loose=loose), mock.patch.object(selfprotect, "WAITING_AGAIN_S", 0.0), \
                    mock.patch.object(selfprotect.config, "write_json", side_effect=OSError(errno.ENOSPC, "full")) as wrote:
                k, self.shut = self.k, True
                k._auth_unsaved.reset_mock()
                k._auth_body, k._later_loose, k._auth_later = dict, True, False
                self.assertFalse(k._persist_auth(loose=loose))
                k._write_waiting()
                wrote.assert_not_called()
                self.shut = False
                k._write_waiting()
                self.assertEqual((wrote.call_count, k._auth_later, k._auth_unsaved.called), (1, True, said))
                k._write_waiting()
                self.assertEqual(wrote.call_count, 2)
                k._persist_auth = mock.Mock(return_value=True)
                k._write_waiting()
                k._write_waiting()
                k._persist_auth.assert_called_once_with(loose=loose)
                del k._persist_auth

    def test_without_a_set_it_is_written_when_the_time_is_over(self):
        k = self.k
        self.assertFalse(k._persist_auth(loose=True))
        k._establish_secrets, k._persist_auth = lambda: None, mock.Mock(return_value=True)
        k._sync_secrets()
        k._persist_auth.assert_not_called()
        k.started_mono -= bpflsm.TREE_LEFT_HOLD_NS / 1e9 + 6
        k._sync_secrets()
        k._persist_auth.assert_called_once_with(loose=True)

    def test_other_files_of_the_state_wait_too(self):
        k = self.k
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}):
            config.write_json(config.state_dir() / "x.json", {"n": 0})
            self.addCleanup(config.hold_writes, None)
            config.hold_writes(k._trees_shut)
            n = [1]
            k._put_state("x.json", lambda: {"n": n[0]})
            n[0] = 2
            self.assertEqual(config.read_json(config.state_dir() / "x.json", None), {"n": 0})
            self.shut = False
            k._write_waiting()
            self.assertEqual(config.read_json(config.state_dir() / "x.json", None), {"n": 2})      # lo de ahora, no lo de entonces
            self.assertEqual(k._put_later, {})

    def test_what_closes_them(self):
        """trees_closed_to: con raíces, ocupado y sin este gate en `who`; lo que no se puede mirar no los cierra."""
        mock.patch.stopall()
        me = bpflsm.who_key(1, bpflsm.ROLE_GATE, 2)
        zero = struct.pack("<I", 0)
        base = {"roots": {zero: b"\1" + b"\0" * 15}, "occupied": {zero: struct.pack("<I", 9)}, "who": {}}
        for tables, want in ((base, True), ({**base, "who": {me: zero}}, False), ({**base, "occupied": {}}, False),
                             ({**base, "roots": {zero: b"\0" * 256}}, False), ({}, False)):
            def get(path, flags=0, tables=tables):
                self.assertEqual(flags, bpflsm.BPF_F_RDONLY)
                name = os.path.basename(path)
                self.assertNotIn(name, bpflsm.SEC_ANY_FD, "ni para leer")
                if name not in tables:
                    raise bpflsm.BpfError(errno.ENOENT, "ENOENT")
                return name
            with mock.patch.object(bpflsm, "obj_get", get), mock.patch.object(bpflsm.os, "close"), \
                    mock.patch.object(bpflsm, "map_items", lambda fd, *a, tables=tables: tables[fd]):
                self.assertEqual(bpflsm.trees_closed_to("/s", (1, 2)), want, tables)
                if tables.get("who"):      # el que consta con otro papel, solo si se pregunta por ese papel
                    self.assertTrue(bpflsm.trees_closed_to("/s", (1, 2), (bpflsm.ROLE_GUARD,)))
                    self.assertFalse(bpflsm.trees_closed_to("/s", (1, 2), (bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE)))


class TheAdopterLeads(unittest.TestCase):
    """El gate que adopta un conjunto queda en `lead` al adoptarlo, no en la vuelta siguiente."""

    def guard(self, who, fail=False):
        g = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        g.fds, g.who, self.lead = {"lead": 7}, set(who), {}

        def update(fd, k, v):
            if fail:
                raise bpflsm.BpfError(errno.EPERM, "EPERM")
            self.lead[k] = v
        for name, new in (("map_update", update), ("_elem", lambda cmd, fd, k, v=None, flags=0: self.lead.get(k))):
            p = mock.patch.object(bpflsm, name, new)
            p.start()
            self.addCleanup(p.stop)
        return g

    def test_it_is_this_gate_and_not_the_one_that_left(self):
        me, slot = os.getpid(), struct.pack("<I", bpflsm.LEAD_GATE)
        g = self.guard({(1, bpflsm.ROLE_GATE, 5), (me, bpflsm.ROLE_GATE, 9), (2, bpflsm.ROLE_GUARD, 3)})
        self.lead[slot] = bpflsm.who_key(1, bpflsm.ROLE_GATE, 5)
        self.assertFalse(g.leads())
        g.take_lead()
        self.assertEqual(self.lead, {slot: bpflsm.who_key(me, bpflsm.ROLE_GATE, 9)})
        self.assertTrue(g.leads())

    def test_who_is_not_the_gate_leaves_it(self):
        g = self.guard({(1, bpflsm.ROLE_GATE, 5), (os.getpid(), bpflsm.ROLE_GUARD, 9)})
        g.take_lead()
        self.assertEqual(self.lead, {})
        self.assertFalse(g.leads())

    def test_a_set_without_it_and_one_that_fails(self):
        g = self.guard({(os.getpid(), bpflsm.ROLE_GATE, 9)}, fail=True)
        g.take_lead()                      # lo pone la vuelta
        self.assertFalse(g.leads())
        g.fds = {}
        g.take_lead()
        self.assertTrue(g.leads())

    def test_adopting_is_what_does_it(self):
        self.assertIn("g.take_lead()", inspect.getsource(bpflsm.SecretGuard.adopt))


class ALeaveThatNoLongerHolds(unittest.TestCase):
    """treeops: la autorización la dio un gate que ya no está cuando se usa: se pide otra vez, con tope."""

    def run_it(self, denied, asked=True, awaited=True, err=errno.EPERM):
        n = {"ask": 0, "do": 0}

        def ask():
            n["ask"] += 1
            return asked

        def do():
            n["do"] += 1
            if n["do"] <= denied:
                raise PermissionError(err, "no")
        with mock.patch.object(treeops, "_awaited", lambda: awaited), mock.patch.object(treeops.time, "sleep"):
            try:
                treeops._with_leave(ask, do)
            except PermissionError:
                return n["ask"], n["do"], "raised"
        return n["ask"], n["do"], "done"

    def test_asked_again_and_done(self):
        self.assertEqual(self.run_it(0), (1, 1, "done"))
        self.assertEqual(self.run_it(2), (3, 3, "done"))

    def test_with_a_limit_and_only_when_it_can_help(self):
        most = treeops.AGAIN + 1
        self.assertEqual(self.run_it(99), (most, most, "raised"))
        self.assertEqual(self.run_it(99, asked=False), (1, 1, "raised"), "no hizo falta pedirla")
        self.assertEqual(self.run_it(99, awaited=False), (1, 1, "raised"), "nadie se la cierra")
        self.assertEqual(self.run_it(99, err=errno.EACCES), (1, 1, "raised"))

    def test_removing_and_replacing_go_through_it(self):
        with tempfile.TemporaryDirectory() as d:
            p, real, left = os.path.join(d, "x"), os.unlink, [1]
            open(p, "w").close()

            def unlink(path, *a, **k):
                if left:
                    left.pop()
                    raise PermissionError(errno.EPERM, "no")
                return real(path, *a, **k)
            with mock.patch.object(treeops, "_ask_first", lambda what, q: True), \
                    mock.patch.object(treeops, "_awaited", lambda: True), mock.patch.object(treeops.time, "sleep"), \
                    mock.patch.object(treeops.os, "unlink", unlink):
                self.assertTrue(treeops.remove(p))
            done, tries = [], [1]

            def put():
                if tries:
                    tries.pop()
                    raise PermissionError(errno.EPERM, "no")
                done.append(1)
            with mock.patch.object(treeops, "before_replace", lambda *a: True), \
                    mock.patch.object(treeops, "_awaited", lambda: True), mock.patch.object(treeops.time, "sleep"):
                treeops.replace("/etc/x", "/etc/y", b"", put)
            self.assertEqual(done, [1])


class TheGuardianThatLeaves(unittest.TestCase):
    """Al irse por una salida aceptada quita su registro de los conjuntos con sus hilos aún trabajando: desde ahí lo que
    quiten o pongan se pide al gate, y sin su permiso ni se intenta."""

    def setUp(self):
        self.shut, self.answer, self.asked = True, None, []
        known, gone = list(treeops._known), list(treeops._left)
        self.addCleanup(lambda: (treeops._known.__setitem__(slice(None), known),
                                 treeops._left.__setitem__(slice(None), gone)))
        treeops._known[0], treeops._left[0] = os.getpid(), 0
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "x")
        open(self.path, "w").close()

        def ask(req, *a, **k):
            self.asked.append(req["op"])
            return self.answer
        for obj, name, new in ((treeops.os, "geteuid", lambda: 0), (selfprotect, "in_own_unit", lambda u: False),
                               (treeops, "protected", lambda p: True), (treeops, "in_tmp", lambda p: False),
                               (selfprotect, "known_to_gate", lambda *a: True), (selfprotect, "ask_gate", ask),
                               (bpflsm, "secret_sets", lambda: ["/sys/fs/bpf/arx-sec-1"]),
                               (bpflsm, "trees_closed_to", lambda *a: self.shut),
                               (selfprotect, "_stat", lambda pid: (1, 5))):
            p = mock.patch.object(obj, name, new, create=True)
            p.start()
            self.addCleanup(p.stop)

    def test_while_it_is_registered_nothing_is_asked(self):
        self.assertTrue(treeops.remove(self.path))
        self.assertEqual(self.asked, [])

    def test_once_it_leaves_it_asks_and_without_leave_nothing_is_tried(self):
        treeops.leaving()
        for self.answer in (None, {"ok": False, "why": "set"}, {"ok": False, "why": "grant"}):
            with mock.patch.object(treeops.os, "unlink") as unlink, self.assertRaises(treeops.Refused):
                treeops.remove(self.path)
            unlink.assert_not_called()
        self.answer = {"ok": True}
        self.assertTrue(treeops.remove(self.path))
        self.assertEqual(self.asked, ["tree_remove"] * 4)

    def test_with_the_trees_open_it_is_done(self):
        treeops.leaving()
        self.shut = False
        self.assertTrue(treeops.remove(self.path))

    def test_who_was_about_to_do_it_asks_too(self):
        """El hilo que ya había mirado que no hacía falta pedirlo, y el registro se fue antes de hacerlo."""
        did, asks = [], []

        def ask():
            asks.append(1)
            if len(asks) == 1:
                treeops.leaving()
                return False
            raise treeops.Refused("x", "wait")
        with self.assertRaises(treeops.Refused):
            treeops._with_leave(ask, lambda: did.append(1))
        self.assertEqual((len(asks), did), (2, []))

    def test_it_waits_for_what_is_being_done(self):
        """Lo que un hilo está quitando termina antes de que se dé por ido."""
        seen = []

        def do():
            t = threading.Thread(target=treeops.leaving)
            t.start()
            t.join(0.1)
            seen.append(treeops._left[0])
            self.addCleanup(t.join)
        treeops._with_leave(lambda: False, do)
        self.assertEqual(seen, [0])

    def test_leaving_comes_before_its_entry_goes(self):
        order = []
        with mock.patch.object(selfprotect, "_guard_registered", lambda p: True), \
                mock.patch.object(bpflsm, "obj_get", lambda *a: os.open(os.devnull, os.O_RDONLY)), \
                mock.patch.object(treeops, "leaving", lambda: order.append("leaving")), \
                mock.patch.object(bpflsm, "map_delete", lambda *a: order.append("who")), \
                mock.patch.object(selfprotect, "vacate_if_dead", lambda *a: None):
            selfprotect.guardian_leave_secrets()
        self.assertEqual(order, ["leaving", "who"])


class ASetThatWillNeverHaveRoom(unittest.TestCase):
    """_regenerate: un conjunto heredado en cuyo «ids» no cabe lo de esta versión, ni va a caber, pasa a uno nuevo con
    todo (ficheros, retenido, episodios, anclas, los ids del backend, lo de los árboles y el guardián), anotado antes de guardar
    nada, y el de antes se quita. Sin hueco: el nuevo guarda antes de que el viejo se vaya."""
    GUARD = (55, bpflsm.ROLE_GUARD, 66)

    def setUp(self):
        self.order = []
        old = mock.Mock(pinned=True, path="/sys/fs/bpf/arx-sec-1", files={(1, 2, 3)})
        old.who = {(1, bpflsm.ROLE_GATE, 2), self.GUARD}
        old.ids = {"who": 1, "files": 2, "g_denied": 31, "g_protect": 32}
        old.ids_prunable.return_value = 0
        old.episodes.return_value = {}
        old.anchors.return_value = {}
        old.attempts.return_value = []
        old.unpin.side_effect = lambda: self.order.append("old.unpin")
        self.old = old
        new = mock.Mock(pinned=True, path="/sys/fs/bpf/arx-sec-2")
        new.who = {(1, bpflsm.ROLE_GATE, 2)}
        new.generation.return_value = 0
        new.set_files.side_effect = lambda *a, **kw: self.order.append("new.set_files")
        new.set_who.side_effect = lambda who: self.order.append("new.set_who")
        new.carry_trees.side_effect = lambda o: self.order.append("new.carry_trees")
        self.new = new
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = __import__("threading").Lock()
        k.events, k.sec, k.sec_state = [], old, "kernel"
        k._me = lambda: (1, 2)
        k.creating = lambda: contextlib.nullcontext()
        def record(sec=None):
            self.order.append(("record", sec))
            if sec is not None:
                k.auth["set"] = {"name": os.path.basename(sec.path)}
            return True
        k._record_set = record
        k._record_intent = lambda name: self.order.append("intent") or True
        k._mark_made = lambda sec: None
        k.auth = {"set": {"name": "arx-sec-1"}}
        k._persist_auth = lambda now=False: True
        self.k = k
        self.alive = {self.GUARD[0]: self.GUARD[2]}           # pid → comienzo
        p = mock.patch.object(selfprotect, "_stat", lambda pid: (1, self.alive[pid]) if pid in self.alive else None)
        p.start()
        self.addCleanup(p.stop)

    def regen(self):
        with mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: True), \
                mock.patch.object(bpflsm.SecretGuard, "create", lambda me, name=None: self.new), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            got = self.k._regenerate()
        return got, out.getvalue()

    def test_everything_moves_and_the_old_goes_last(self):
        got, said = self.regen()
        self.assertTrue(got)
        self.assertIs(self.k.sec, self.new)
        self.assertEqual(self.order[:2], ["intent", ("record", self.new)], "P1: anotado antes de que guarde nada")
        self.assertLess(self.order.index("new.set_files"), self.order.index("old.unpin"))
        self.assertLess(self.order.index("new.carry_trees"), self.order.index("old.unpin"))
        self.new.guard_ids.assert_called_once_with({"g_denied": 31, "g_protect": 32})
        self.new.set_who.assert_called_once_with({(1, bpflsm.ROLE_GATE, 2), self.GUARD})
        self.old.close.assert_called_once()
        self.assertEqual([e["action"] for e in self.k.events], ["self_set_renewed"])
        self.assertIn("conjunto nuevo", said)
        got = selfprotect.findings([dict(self.k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "info")
        self.assertIn("arx-sec-1", got[0]["detail"])

    def test_the_guardian_is_in_before_the_trees_close(self):
        self.assertTrue(self.regen()[0])
        self.assertLess(self.order.index("new.set_who"), self.order.index("new.carry_trees"))

    def test_only_the_same_process_is_carried(self):
        """El que constaba y ya no es ese proceso (se fue, o su pid es de otro) no pasa al conjunto nuevo."""
        for alive in ({}, {self.GUARD[0]: self.GUARD[2] + 1}):
            self.alive, self.k.sec = alive, self.old
            self.new.set_who.reset_mock()
            self.assertTrue(self.regen()[0])
            self.new.set_who.assert_not_called()

    def test_not_while_something_can_still_be_let_go(self):
        self.old.ids_prunable.return_value = 2
        self.assertFalse(self.regen()[0])
        self.assertIs(self.k.sec, self.old)

    def test_not_during_an_update(self):
        self.old.who = self.old.who | {(9, bpflsm.ROLE_RELAY, 9)}
        self.assertFalse(self.regen()[0])

    def test_if_moving_fails_the_old_stays_recorded(self):
        self.new.set_files.side_effect = OSError(errno.ENOSPC, "ENOSPC")
        self.assertFalse(self.regen()[0])
        self.assertIs(self.k.sec, self.old)
        self.new.unpin.assert_called_once()
        self.old.unpin.assert_not_called()
        self.assertEqual(self.k.auth.get("set"), {"name": "arx-sec-1"}, "lo anotado vuelve a ser el de antes")

    def test_the_gate_does_it_when_the_upgrade_does_not_fit(self):
        self.old.upgrade_programs.side_effect = bpflsm.BpfError(errno.E2BIG, "E2BIG")
        with mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: True), \
                mock.patch.object(bpflsm.SecretGuard, "create", lambda me, name=None: self.new), \
                contextlib.redirect_stdout(io.StringIO()):
            self.k._mend_set({}, upgrade=True)
        self.assertIs(self.k.sec, self.new)
        self.assertEqual(self.k.sec_state, "kernel")

    def room(self, now: float = 100.0):
        with mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: True), \
                mock.patch.object(bpflsm.SecretGuard, "create", lambda me, name=None: self.new), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: now), \
                contextlib.redirect_stdout(io.StringIO()):
            self.k._make_room()

    def test_the_backend_that_did_not_fit_gets_a_set_with_room(self):
        self.k.ids_full, self.k._registered = True, lambda: True
        self.old.ids_short.return_value = True
        self.room()
        self.assertIs(self.k.sec, self.new)
        self.assertFalse(self.k.ids_full)

    def test_a_set_of_this_size_is_not_made_again(self):
        self.k.ids_full, self.k._registered = True, lambda: True
        self.old.ids_short.return_value = False
        self.room()
        self.assertIs(self.k.sec, self.old)
        self.assertFalse(self.k.ids_full, "si vuelve a no caber, se vuelve a decir")

    def test_not_from_a_gate_that_is_not_in_the_set(self):
        self.k.ids_full, self.k._registered = True, lambda: False
        self.old.ids_short.return_value = True
        self.room()
        self.assertIs(self.k.sec, self.old)
        self.assertTrue(self.k.ids_full)

    def test_it_waits_longer_each_time_it_cannot(self):
        self.k._registered = lambda: True
        self.old.ids_short.return_value = True
        self.old.ids_prunable.return_value = 1
        with mock.patch.object(self.k, "_regenerate", side_effect=self.k._regenerate) as again:
            tries = []
            for now in range(100, 100 + 4 * int(selfprotect.MEND_WAIT_S)):
                self.k.ids_full, had = True, again.call_count
                self.room(float(now))
                if again.call_count > had:
                    tries.append(now - 100)
            self.assertEqual(tries, [0, int(selfprotect.MEND_WAIT_S), 3 * int(selfprotect.MEND_WAIT_S)])
            self.old.ids_prunable.return_value = 0
            self.k.ids_full = True
            self.room(1e6)
        self.assertIs(self.k.sec, self.new)

    def test_the_size_is_the_one_of_its_map(self):
        g = bpflsm.SecretGuard("/x", {"ids": 4}, {}, True)
        for size, short in ((32, True), (bpflsm.MAX_IDS, False)):
            with mock.patch.object(bpflsm, "map_info", lambda fd, size=size: {"id": 1, "max": size}):
                self.assertIs(g.ids_short(), short)
        with mock.patch.object(bpflsm, "map_info", side_effect=OSError(errno.EPERM, "EPERM")):
            self.assertIs(g.ids_short(), False)

    def test_the_count_of_what_can_be_let_go(self):
        g = bpflsm.SecretGuard("/x", {"ids": 4}, {"who": 900, "g_denied": 31}, True)
        with mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, n=0: {
                struct.pack("<I", 900): b"", struct.pack("<I", 31): b"", struct.pack("<I", 77): b""}):
            self.assertEqual(g.ids_prunable(), 1, "el 77, de otro gate")


if __name__ == "__main__":
    unittest.main()

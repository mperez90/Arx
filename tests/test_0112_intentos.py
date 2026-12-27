"""El registro de los intentos negados (0.1.2): una entrada por proceso y clase, leída y borrada en cada vuelta, y un
contador de los que no cupieron con su aviso.

Los programas se ejecutan en una máquina de prueba; los mapas, en un diccionario. Nada de esto toca el núcleo.
"""
import errno
import os
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_0112_gaterelay import ByteVM  # noqa: E402

from arx.modules import bpflsm, modguard, selfprotect  # noqa: E402

W = 500                                                  # de Arx
OUT, OUT2 = 4242, 4194303                                # de fuera (el segundo, el pid más alto que hay)
LOST = struct.pack("<I", bpflsm.TRIES_LOST)


def value(n, sig=9, target=7, uid=0, comm=b"prueba"):
    return struct.pack("<QQQQ", n, sig, target, uid) + comm.ljust(16, b"\0")


class Kernel:
    """Un mapa hash del núcleo: con `size` entradas no admite más claves, y las que están se actualizan."""

    def __init__(self, size=bpflsm.MAX_DENIED, deletes=True):
        self.table, self.size, self.deletes = {}, size, deletes

    def update(self, fd, key, val):
        if key not in self.table and len(self.table) >= self.size:
            raise bpflsm.BpfError(errno.E2BIG, "full")
        self.table[key] = val

    def take(self, fd, key, size):
        if not self.deletes:
            raise bpflsm.BpfError(errno.EPERM, "no")
        if key not in self.table:
            raise bpflsm.BpfError(errno.ENOENT, "gone")
        return self.table.pop(key)

    def patched(self, test):
        for name, fn in (("map_items", lambda fd, ks, vs, limit=0: dict(self.table)), ("map_take", self.take),
                         ("map_update", self.update),
                         ("map_delete", lambda fd, k: self.deletes and self.table.pop(k, None) is not None)):
            p = mock.patch.object(bpflsm, name, fn)
            p.start()
            test.addCleanup(p.stop)
        return self


class VM(ByteVM):
    """Con el mapa de los intentos entero (48 bytes por valor, lo sumado por puntero vuelve a la tabla) y con tope."""

    def __init__(self, *a, size=bpflsm.MAX_DENIED, **k):
        super().__init__(*a, **k)
        self.size, self.at = size, {}

    def helper(self, n, r):
        if n == bpflsm.HELPER_MAP_UPDATE:
            t = self.tables.setdefault(self._name(r[1]), {})
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(4))
            if r[4] == bpflsm.BPF_NOEXIST and key in t:
                return self.M64 - errno.EEXIST + 1
            if key not in t and len(t) >= self.size:
                return self.M64 - errno.E2BIG + 1
            t[key] = bytes(self.mem.get(r[3] + i, 0) for i in range(bpflsm.TRIES_VALUE))
            return 0
        got = super().helper(n, r)
        if n == bpflsm.HELPER_MAP_LOOKUP and got and self._name(r[1]) == "tries":
            self.at[bytes(self.mem.get(r[2] + i, 0) for i in range(4))] = got
        return got

    def run(self, code, ctx):
        got = super().run(code, ctx)
        for key, a in self.at.items():
            self.tables["tries"][key] = bytes(self.mem.get(a + i, 0) for i in range(bpflsm.TRIES_VALUE))
        self.at = {}
        return got


MAPS = {"protect": 3, "state": 4, "tries": 5}
KEYS = {"protect": 4, "state": 4, "tries": 4}


class WhatTheProgramNotes(unittest.TestCase):
    def setUp(self):
        self.tables = {"protect": {struct.pack("<I", W): struct.pack("<I", bpflsm.ROLE_GUARD)},
                       "state": {struct.pack("<I", 0): struct.pack("<QQ", 0, 0)}, "tries": {LOST: value(0, 0, 0)}}

    def signal(self, pid, sig, size=bpflsm.MAX_DENIED):
        vm = VM(MAPS, self.tables, KEYS, pid, size=size)
        ctx, task = 0x5000, 0x6000
        vm.put(ctx, 8, task)
        vm.put(ctx + 16, 8, sig)
        vm.put(task + 24, 4, W)
        return vm.run(bpflsm.kill_program({"tgid": 24}, 3, 4, 5), ctx)

    def noted(self):
        return {k: struct.unpack_from("<QQQ", v) for k, v in self.tables["tries"].items()}

    def test_one_entry_for_each_process_and_kind(self):
        for pid, sig in ((OUT, 9), (OUT, 9), (OUT, 19), (OUT2, 9)):
            self.assertEqual(self.signal(pid, sig), "deny")
        got = self.noted()
        self.assertEqual(got.pop(LOST)[0], 0)
        self.assertEqual(got, {bpflsm.try_key(OUT, 9): (2, 9, W), bpflsm.try_key(OUT, 19): (1, 19, W),
                               bpflsm.try_key(OUT2, 9): (1, 9, W)})

    def test_what_is_allowed_is_not_noted(self):
        self.assertEqual(self.signal(OUT, 0), "allow")
        self.assertEqual(self.signal(W, 9), "allow")
        self.assertEqual(set(self.noted()), {LOST})

    def test_with_no_room_it_is_denied_and_counted(self):
        self.assertEqual(self.signal(OUT, 9, size=2), "deny")
        for _ in range(3):
            self.assertEqual(self.signal(OUT2, 9, size=2), "deny")
        self.assertEqual(self.signal(OUT, 9, size=2), "deny")
        got = self.noted()
        self.assertEqual(set(got), {LOST, bpflsm.try_key(OUT, 9)})
        self.assertEqual((got[LOST][0], got[bpflsm.try_key(OUT, 9)][0]), (3, 2))

    def test_without_the_counter_it_is_denied_the_same(self):
        self.tables["tries"] = {bpflsm.try_key(1, 1): value(1)}
        self.assertEqual(self.signal(OUT, 9, size=1), "deny")
        self.assertEqual(set(self.tables["tries"]), {bpflsm.try_key(1, 1)})

    def ptrace(self, pid, target, size=bpflsm.MAX_DENIED):
        """La cola de verdad con ese destino, sin lo que decide si se niega."""
        vm = VM(MAPS, self.tables, KEYS, pid, size=size)
        return vm.run(bpflsm.assemble([
            bpflsm.call(bpflsm.HELPER_PID_TGID), bpflsm.rsh_imm(0, 32), bpflsm.stx_w(10, 0, -12),
            bpflsm.mov_imm(8, target), bpflsm.mov_imm(7, bpflsm.PTRACE_MARK), *bpflsm._note_try(5, -12),
            bpflsm.mov_imm(0, -bpflsm.EPERM), bpflsm.exit_()]), 0x5000)

    def test_each_target_has_its_own_entry(self):
        for target in (77, 78, 77, 79, 78, 77):
            self.assertEqual(self.ptrace(OUT, target), "deny")
        self.ptrace(OUT2, 78)
        got = self.noted()
        self.assertEqual(got.pop(LOST)[0], 0)
        key = lambda pid, slot: bpflsm.try_key(pid, bpflsm.PTRACE_MARK, slot)       # noqa: E731
        self.assertEqual(got, {key(OUT, 0): (3, 255, 77), key(OUT, 1): (2, 255, 78), key(OUT, 2): (1, 255, 79),
                               key(OUT2, 0): (1, 255, 78)})

    def test_the_ones_after_the_last_slot_are_counted_together(self):
        for target in range(100, 100 + bpflsm.TRY_TARGETS + 5):
            self.ptrace(OUT, target)
        self.ptrace(OUT, 100)
        got = self.noted()
        self.assertEqual(got.pop(LOST)[0], 0)
        self.assertEqual(len(got), bpflsm.TRY_TARGETS + 1)
        self.assertEqual(got[bpflsm.try_key(OUT, 255)], (2, 255, 100))
        self.assertEqual(got[bpflsm.try_key(OUT, 255, bpflsm.TRY_TARGETS)], (5, 255, 100 + bpflsm.TRY_TARGETS + 4))
        k = Kernel().patched(self)
        k.table = dict(self.tables["tries"])
        read, lost = bpflsm.drain_tries(5, {})
        self.assertEqual((lost, sum(a["n"] for a in read)), (0, bpflsm.TRY_TARGETS + 6))
        self.assertEqual({a["sender"] for a in read}, {OUT})
        self.assertEqual([a["more"] for a in read if "more" in a], [5])

    def test_another_target_with_no_room_is_counted_apart(self):
        for target in (77, 78, 79, 77):
            self.assertEqual(self.ptrace(OUT, target, size=2), "deny")
        got = self.noted()
        self.assertEqual((got[LOST][0], got[bpflsm.try_key(OUT, 255)]), (2, (2, 255, 77)))
        self.assertEqual(len(got), 2)

    def test_the_classes_do_not_meet(self):
        from arx.modules import coreguard, procguard
        marks = {v for m in (bpflsm, coreguard, procguard) for n, v in vars(m).items()
                 if n.endswith("_MARK") and isinstance(v, int) and v > 64}
        self.assertGreater(len(marks), 15)
        self.assertEqual(len({m & bpflsm.TRY_CLASS_MASK for m in marks}), len(marks))
        self.assertTrue(all(m & bpflsm.TRY_CLASS_MASK > 64 for m in marks), "ni con las señales")

    def test_the_set_notes_the_same_way(self):
        """La cola de los programas del conjunto fijado: la misma, con el tgid en su sitio de la pila."""
        off = {"group_leader": 1, "start": 2, "tgid": 24}
        maps, keys = {"who": 3, "tries": 5}, {"who": 16, "tries": 4}
        tables = {"who": {}, "tries": {LOST: value(0, 0, 0)}}
        for mark in (bpflsm.PIN_MARK, bpflsm.SECRET_MARK, bpflsm.SECRET_MARK):
            vm = VM(maps, tables, keys, OUT)
            code = bpflsm.assemble([
                bpflsm.call(bpflsm.HELPER_PID_TGID), bpflsm.rsh_imm(0, 32), bpflsm.stx_w(10, 0, -16),
                bpflsm.mov_imm(8, 77), bpflsm.mov_imm(7, mark), ("jeq_imm", 8, 0, "allow"), *bpflsm._sec_tail(5)])
            self.assertEqual(vm.run(code, 0x5000), "deny", off)
        got = {k: struct.unpack_from("<QQQ", v) for k, v in tables["tries"].items() if k != LOST}
        self.assertEqual(got, {bpflsm.try_key(OUT, bpflsm.PIN_MARK): (1, bpflsm.PIN_MARK, 77),
                               bpflsm.try_key(OUT, bpflsm.SECRET_MARK): (2, bpflsm.SECRET_MARK, 77)})


class HowManyTargetsAreSaid(unittest.TestCase):
    def event(self, target, n=1, **k):
        return {"at": 1.0, "action": "self_denied", "sender": OUT, "comm": "uno", "exe": "/opt/uno", "uid": 0,
                "sig": bpflsm.PTRACE_MARK, "n": n, "target": target, **k}

    def said(self, *events):
        from arx.modules import selfprotect
        return [f["detail"] for f in selfprotect.findings(list(events))]

    def test_one_finding_with_how_many_targets(self):
        [text] = self.said(self.event(77, 2), self.event(78), self.event(79, 4))
        self.assertIn("(7 ", text)
        self.assertTrue(text.endswith("; en 3 destinos distintos"), text)
        [text] = self.said(self.event(77, 2))
        self.assertNotIn("destinos", text)

    def test_the_ones_that_did_not_fit_are_said(self):
        [text] = self.said(*[self.event(70 + i) for i in range(bpflsm.TRY_TARGETS)], self.event(90, 12, more=12))
        self.assertIn("(19 ", text)
        self.assertIn(f"en más de {bpflsm.TRY_TARGETS} destinos distintos (12 de esas veces", text)

    def test_two_programs_are_two(self):
        self.assertEqual(len(self.said(self.event(77), {**self.event(78), "sender": OUT2, "comm": "dos"})), 2)

    def test_in_the_ones_that_say_which_target(self):
        """Un sysctl, un límite o memoria del núcleo: uno por destino, y en el último cuántos iban con él."""
        from arx.modules import coreguard, procguard
        for sig, target in ((bpflsm.SWITCH_MARK, 0), (procguard.LIMIT_MARK, 1 << 32 | W), (coreguard.CORE_MARK, coreguard.KCORE)):
            texts = self.said({**self.event(target), "sig": sig}, {**self.event(target, 3, more=3), "sig": sig})
            self.assertEqual(len(texts), 2, sig)
            self.assertNotIn("destinos", texts[0])
            self.assertIn("(3 de esas veces", texts[1])


class WhatIsRead(unittest.TestCase):
    def test_read_and_out(self):
        k = Kernel().patched(self)
        k.table = {LOST: value(0), bpflsm.try_key(OUT, 9): value(3, 9), bpflsm.try_key(OUT, 253): value(1, 253),
                   bpflsm.try_key(OUT2, 255): value(1, 255, uid=1000)}
        seen = {}
        got, lost = bpflsm.drain_tries(5, seen)
        self.assertEqual({(a["sender"], a["sig"], a["n"]) for a in got}, {(OUT, 9, 3), (OUT, 253, 1), (OUT2, 255, 1)})
        self.assertEqual({a["uid"] for a in got if a["sender"] == OUT2}, {1000})
        self.assertEqual((lost, set(k.table), seen), (0, {LOST}, {}))
        self.assertEqual(bpflsm.drain_tries(5, seen), ([], 0))
        k.table[bpflsm.try_key(OUT, 9)] = value(1, 9)                    # otra vez, desde cero: cuenta entera
        self.assertEqual([a["n"] for a in bpflsm.drain_tries(5, seen)[0]], [1])

    def test_a_full_map_takes_new_ones_after_a_read(self):
        k = Kernel(size=64).patched(self)
        bpflsm.seed_tries(5)
        for i in range(63):
            k.update(5, bpflsm.try_key(1000 + i, 9), value(1))
        with self.assertRaises(bpflsm.BpfError):
            k.update(5, bpflsm.try_key(OUT, 253), value(1, 253))
        self.assertEqual(len(bpflsm.drain_tries(5, {})[0]), 63)
        k.update(5, bpflsm.try_key(OUT, 253), value(1, 253))
        self.assertEqual([a["sender"] for a in bpflsm.drain_tries(5, {})[0]], [OUT])

    def test_where_it_cannot_be_taken_out_it_counts_once(self):
        k = Kernel(deletes=False).patched(self)
        k.table = {bpflsm.try_key(OUT, 9): value(2)}
        seen = {}
        self.assertEqual([a["n"] for a in bpflsm.drain_tries(5, seen)[0]], [2])
        self.assertEqual(bpflsm.drain_tries(5, seen)[0], [])
        k.table[bpflsm.try_key(OUT, 9)] = value(5)
        self.assertEqual([a["n"] for a in bpflsm.drain_tries(5, seen)[0]], [3])
        k.deletes = True                                                  # y al poder, lo que falta y fuera
        k.table[bpflsm.try_key(OUT, 9)] = value(6)
        self.assertEqual([a["n"] for a in bpflsm.drain_tries(5, seen)[0]], [1])
        self.assertEqual((set(k.table), seen.get(struct.unpack("<I", bpflsm.try_key(OUT, 9))[0])), ({LOST}, None))

    def test_what_another_reader_took_is_not_told_twice(self):
        k = Kernel().patched(self)
        entry = {bpflsm.try_key(OUT, 9): value(2)}
        with mock.patch.object(bpflsm, "map_items", lambda *a, **kw: dict(entry)):
            self.assertEqual(bpflsm.drain_tries(5, {})[0], [])
        self.assertEqual(set(k.table), {LOST})

    def test_the_ones_that_did_not_fit(self):
        k = Kernel().patched(self)
        k.table = {LOST: value(7)}
        seen = {}
        self.assertEqual(bpflsm.drain_tries(5, seen), ([], 7))
        self.assertEqual(bpflsm.drain_tries(5, seen), ([], 0))            # el contador, a cero
        self.assertEqual(struct.unpack_from("<Q", k.table[LOST])[0], 0)
        with mock.patch.object(bpflsm, "seed_tries", lambda fd: False):   # sin poder ponerlo a cero, solo lo nuevo
            k.table = {LOST: value(4)}
            self.assertEqual(bpflsm.drain_tries(5, seen)[1], 4)
            self.assertEqual(bpflsm.drain_tries(5, seen)[1], 0)
            k.table = {LOST: value(9)}
            self.assertEqual(bpflsm.drain_tries(5, seen)[1], 5)

    def test_a_map_of_an_earlier_schema(self):
        """La clave era el tgid solo y no había contador: se entiende igual, y lleno no se sabe cuántos faltan."""
        k = Kernel().patched(self)
        k.table = {struct.pack("<I", OUT): value(2, 253)}
        got, lost = bpflsm.drain_tries(5, {})
        self.assertEqual([(a["sender"], a["sig"], a["n"]) for a in got], [(OUT, 253, 2)])
        self.assertEqual((lost, set(k.table)), (0, {LOST}), "y desde ahora, con contador")
        k.table = {struct.pack("<I", 1 + i): value(1) for i in range(bpflsm.MAX_DENIED)}
        got, lost = bpflsm.drain_tries(5, {})
        self.assertEqual((len(got), lost), (bpflsm.MAX_DENIED, None))
        self.assertEqual(bpflsm.drain_tries(5, {}), ([], 0))

    def test_counts_by_process(self):
        k = Kernel().patched(self)
        k.table = {struct.pack("<I", OUT): struct.pack("<Q", 3)}
        seen = {}
        self.assertEqual(bpflsm.drain_counts(5, seen, 8), {OUT: 3})
        self.assertEqual((k.table, seen, bpflsm.drain_counts(5, seen, 8)), ({}, {}, {}))
        k.deletes = False
        k.table = {struct.pack("<I", OUT): struct.pack("<Q", 3)}
        self.assertEqual(bpflsm.drain_counts(5, seen, 8), {OUT: 3})
        self.assertEqual(bpflsm.drain_counts(5, seen, 8), {})

    def test_the_module_guard_reads_its_own_out(self):
        k = Kernel().patched(self)
        k.table = {struct.pack("<I", OUT): struct.pack("<Q", 2)}
        mg = modguard.ModGuard.__new__(modguard.ModGuard)
        mg.log_fd, mg.denied_fd, mg.seen_denied, mg.bpf_loads = 6, 7, {}, False
        mg.requests_on = False
        with mock.patch.object(bpflsm, "map_items",
                               lambda fd, ks, vs, limit=0: dict(k.table) if fd == 7 else {}):
            self.assertEqual([(a["pid"], a["n"], a["kind"]) for a in mg.attempts()], [(OUT, 2, "arx_bpf")])
        self.assertEqual(k.table, {})


class TheMapsStartWithTheirCounter(unittest.TestCase):
    def test_both(self):
        done = []
        off = {k: 8 for k in ("open", "unlink", "rename", "umount", "map", "kill", "ptrace", "ioctl", "lock",
                              "group_leader", "start", "f_inode", "i_ino", "i_sb", "s_dev", "i_generation", "d_inode",
                              "mnt_sb", "map_id", "tgid", "f_mode", "s_magic")}
        fds = iter(range(100, 200))
        names = {}

        def create(ks, vs, n, name, *a, **k):
            fd = next(fds)
            names[fd] = name
            return fd
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "self_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "map_create", create), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": fd}), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: done.append((names[fd], k, v))), \
                mock.patch.object(bpflsm, "prog_load", lambda *a, **k: (done.append("prog") or 300, "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: 400):
            for make, name in ((lambda: bpflsm.SelfGuard(f.name), b"arx_self_tries"),
                               (lambda: bpflsm.SecretGuard.create((1, 2), btf_path=f.name, pin=False),
                                b"arx_sec_tries")):
                done.clear()
                g = make()
                self.assertEqual(g.lost, 0)
                self.assertIn((name, LOST, b"\0" * bpflsm.TRIES_VALUE), done)
                self.assertLess(done.index((name, LOST, b"\0" * bpflsm.TRIES_VALUE)), done.index("prog"), name)


class ASetOfTheSchemaBefore(unittest.TestCase):
    """El conjunto que dejó un gate de esquema 3: los programas de ahora en todos sus enlaces, y el esquema sube."""

    def adopted(self, schema):
        g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-77", {"occupied": 7, "tries": 8}, {}, False)
        g.schema, done = schema, []
        with mock.patch.object(g, "_new_maps", lambda: done.append("maps")), \
                mock.patch.object(g, "mend", lambda links, btf_path=None: done.append(sorted(links))), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: done.append((fd, struct.unpack("<I", v)[0]))):
            self.assertTrue(g.upgrade_programs())
        return g.schema, done

    def test_it_gets_the_programs_and_the_number(self):
        schema, done = self.adopted(3)
        self.assertEqual(schema, bpflsm.SET_SCHEMA)
        self.assertEqual(done, ["maps", sorted(bpflsm.SEC_LINKS), (7, bpflsm.SET_SCHEMA)],
                         "los mapas que faltan, antes que los programas que los usan")

    def test_one_of_now_is_left_as_it_is(self):
        self.assertEqual(self.adopted(bpflsm.SET_SCHEMA), (bpflsm.SET_SCHEMA, []))


class WhatIsSaid(unittest.TestCase):
    def keeper(self, sg=None, sec=None):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.sg, k.sec, k.mg, k.kc = threading.Lock(), [], sg, sec, None, None
        return k

    def guard(self, lost, cls=bpflsm.SelfGuard):
        g = cls.__new__(cls)
        g.tries_fd, g.fds, g.seen, g.lost, g.tpm_strict = 5, {"tries": 5}, {}, 0, True
        self.lost = lost
        return g

    def poll(self, k):
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None), \
                mock.patch.object(bpflsm, "drain_tries", lambda fd, seen: ([], self.lost)):
            return [e for e in k.poll() if e["action"] == "self_tries_full"]

    def test_critical_with_the_count(self):
        for kind in ("sg", "sec"):
            k = self.keeper(**{kind: self.guard(12, bpflsm.SelfGuard if kind == "sg" else bpflsm.SecretGuard)})
            ev, = self.poll(k)
            f, = selfprotect.findings([ev])
            self.assertEqual((ev["n"], f["sev"], f["kind"]), (12, "crit", "self_tamper"), kind)
            self.assertIn("12", f["detail"])
            self.lost = 0
            self.assertEqual(self.poll(k), [], kind)

    def test_or_without_it_when_it_is_not_known(self):
        f, = selfprotect.findings(self.poll(self.keeper(sec=self.guard(None, bpflsm.SecretGuard))))
        self.assertEqual(f["sev"], "crit")
        self.assertIn("lleno", f["detail"])

    def test_nothing_when_all_fit(self):
        self.assertEqual(self.poll(self.keeper(sg=self.guard(0))), [])
        self.assertEqual(selfprotect._tries_full(object()), [])


if __name__ == "__main__":
    unittest.main()

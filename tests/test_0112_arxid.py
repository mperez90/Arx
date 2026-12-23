"""0.1.2 (arxid) · Quién es Arx lo dice su identidad comprobada, y con ella se decide lo que solo Arx puede hacer: el gate
la tiene en sus mapas del núcleo, el guardián se presenta antes de necesitarla, y los sockets de Arx son los que abrió él.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import collections  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import (bpflsm, flowwatch, gate, kguard, kshield, modguard, ownmark, rootcheck, selfnet,  # noqa: E402
                         selfprotect, service)

GUARD, GATE = "arx.service", "arx-gate.service"


class Machine(unittest.TestCase):
    """Procesos de mentira: {pid: (padre, comienzo)}, su cgroup y el proceso principal comprobado de cada unidad."""

    def setUp(self):
        self.stat = {1: (0, 1), 100: (1, 50), 200: (1, 60), 110: (100, 500), 111: (110, 600), 300: (1, 700),
                     310: (300, 710)}
        self.mains = {GUARD: 100, GATE: 200}
        self.cgroup, self.looks = {}, set()
        for name, new in (("_stat", lambda pid: self.stat.get(pid)),
                          ("_main_pid", lambda unit, now=None: self.mains.get(unit)),
                          ("_identity_units", lambda: (GUARD, GATE)),
                          ("_proc_cgroup", lambda pid: self.cgroup.get(pid)),
                          ("_unit_cgroup", lambda unit: f"/system.slice/{unit}"),
                          ("_looks_like_arx", lambda pid, unit: pid in self.looks)):
            p = mock.patch.object(selfprotect, name, new)
            p.start()
            self.addCleanup(p.stop)
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)


class WhoIsArx(Machine):
    def test_its_services_and_what_they_launched(self):
        self.assertEqual([p for p in (100, 200, 110, 111, 300, 310, 1, 999) if selfprotect.is_arx(p)],
                         [100, 200, 110, 111])
        for bad in (None, 0, -1, True, "100"):
            self.assertFalse(selfprotect.is_arx(bad))

    def test_a_reused_parent_number_is_not_the_parent(self):
        self.stat[120] = (100, 40)                       # más viejo que quien lleva ahora el número de su padre
        self.assertFalse(selfprotect.is_arx(120))

    def test_a_service_that_ended_while_looking_is_not_whoever_took_its_number(self):
        seen = iter([(1, 50), (1, 900)])
        self.stat.pop(100)
        with mock.patch.object(selfprotect, "_stat",
                               lambda pid: next(seen) if pid == 100 else self.stat.get(pid)):
            self.assertFalse(selfprotect.is_arx(100))

    def test_a_long_chain_ends(self):
        for i in range(1000, 1000 + selfprotect.LINEAGE_DEPTH + 5):
            self.stat[i] = (i + 1, 5000 - i)
        self.assertFalse(selfprotect.is_arx(1000))

    def test_with_nobody_verified_nobody_is(self):
        self.mains.clear()
        self.assertFalse(any(selfprotect.is_arx(p) for p in self.stat))

    def test_a_service_not_verified_yet_may_be_arx(self):
        self.cgroup, self.looks = {300: f"/system.slice/{GUARD}", 310: f"/system.slice/{GUARD}"}, {300, 310}
        self.assertFalse(selfprotect.maybe_arx(300))     # la unidad ya tiene a su proceso principal
        del self.mains[GUARD]
        self.assertTrue(selfprotect.maybe_arx(300))
        self.assertFalse(selfprotect.maybe_arx(310))     # no lo lanzó el gestor de servicios
        self.looks.discard(300)
        self.assertFalse(selfprotect.maybe_arx(300))     # ni corre el programa de Arx

    def test_what_was_verified_stays_while_it_is_the_same_process(self):
        with mock.patch.object(selfprotect, "arx_identity", lambda: {(100, 50), (200, 60)}):
            self.assertEqual(selfprotect.known_identity(), {(100, 50), (200, 60)})
        with mock.patch.object(selfprotect, "arx_identity", lambda: {(200, 60)}):       # la unidad, en duda
            self.assertEqual(selfprotect.known_identity(), {(100, 50), (200, 60)})
            self.stat[100] = (1, 51)                                                   # ese número es ahora de otro
            self.assertEqual(selfprotect.known_identity(), {(200, 60)})
            del self.stat[200]
        with mock.patch.object(selfprotect, "arx_identity", set):
            self.assertEqual(selfprotect.known_identity(), set())


class TaskUnits(Machine):
    """service.runs_unit: las unidades de Arx que hacen una tarea y terminan, según systemd."""

    def setUp(self):
        super().setUp()
        service._unit_runs.clear()
        self.addCleanup(service._unit_runs.clear)
        self.asked = []
        self.shown = {"arx-learn.service": {"MainPID": "300", "ControlPID": "0"}}
        p = mock.patch.object(selfprotect, "_systemd_show",
                              lambda unit, props: self.asked.append(unit) or self.shown.get(unit, {}))
        p.start()
        self.addCleanup(p.stop)

    def test_what_systemd_launched_and_its_children(self):
        cg = "system.slice/arx-learn.service"
        self.assertTrue(service.runs_unit(300, cg))
        self.assertTrue(service.runs_unit(310, cg))
        self.assertEqual(self.asked, ["arx-learn.service"])            # se pregunta una vez por proceso
        self.stat[300] = (1, 701)                                      # otro proceso con ese número
        self.stat[310] = (300, 710)
        self.shown["arx-learn.service"] = {"MainPID": 0, "ControlPID": 0}
        self.assertFalse(service.runs_unit(310, cg))

    def test_only_those_units_and_only_what_systemd_says(self):
        self.shown.update({"arx-other.service": {"MainPID": "300"}, "arx.service": {"MainPID": "300"}})
        for cg in ("system.slice/arx-other.service", "system.slice/arx.service", "user.slice/arx-learn.service", "", None):
            self.assertFalse(service.runs_unit(300, cg), cg)
        self.assertEqual(self.asked, [])
        self.assertFalse(service.runs_unit(110, "system.slice/arx-learn.service"))    # su ancestro no es el que dice
        self.assertFalse(service.runs_unit(999, "system.slice/arx-learn.service"))    # ya no existe
        self.shown["arx-learn.service"] = {"MainPID": "0", "ControlPID": "300"}
        self.assertTrue(service.runs_unit(310, "system.slice/arx-learn.service"))     # ExecStartPre y compañía


class GateDecides(Machine):
    def test_by_identity_in_its_cgroups(self):
        self.mains[GUARD] = None
        self.cgroup, self.looks = {300: f"/system.slice/{GUARD}"}, {300}
        self.assertEqual(gate._arx_proc(200, "system.slice/arx-gate.service"), "arx")
        self.assertEqual(gate._arx_proc(300, "system.slice/arx.service"), "maybe")
        self.assertIsNone(gate._arx_proc(310, "system.slice/arx.service"))
        self.assertIsNone(gate._arx_proc(200, "system.slice/cron.service"))
        self.assertIsNone(gate._arx_proc(200, None))


class FakeShield:
    def __init__(self, ids=()):
        self.arxid = set(ids)

    def set_arxid(self, ids):
        self.arxid = set(ids)


class TheGateKnowsArx(Machine):
    """El guardián se presenta y el gate lo pone en sus mapas en el acto."""

    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = threading.Lock()
        k.log = []
        k.mg = mock.Mock(hold=lambda: k.log.append("hold"), release=lambda: k.log.append("release"),
                         protect_ids=lambda fds, extra=None: k.log.append("ids"), hold_attempts=lambda: [],
                         forget_extra=lambda: k.log.append("again"))
        k._arx_fds = lambda: [7]
        k._sync_modules = lambda ids=None: k.log.append(("modules", sorted(ids)))
        return k

    def setUp(self):
        super().setUp()
        self.shield = FakeShield()
        for obj, name, new in ((kshield, "_live", lambda: [self.shield]),
                               (selfprotect, "is_service_now", lambda pid: pid == self.mains.get(GUARD)),
                               (selfprotect, "arx_identity",
                                lambda: {(p, self.stat[p][1]) for p in self.mains.values() if p})):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_the_guardian_is_in_the_maps_when_the_gate_answers(self):
        k = self.keeper()
        self.assertEqual(k._greet_guardian(100), {"ok": True, "arxid": True})
        self.assertEqual(self.shield.arxid, {(100, 50), (200, 60)})
        self.assertIn(("modules", [(100, 50), (200, 60)]), k.log)

    def test_it_says_so_only_if_it_is_in_the_maps(self):
        self.shield.set_arxid = lambda ids: None                   # el núcleo no lo admitió
        self.assertEqual(self.keeper()._greet_guardian(100), {"ok": True, "arxid": False})

    def test_nobody_else_is_introduced(self):
        k = self.keeper()
        for pid in (300, 110, None, 999):
            self.assertEqual(k._greet_guardian(pid), {"ok": False, "why": "guardian", "arxid": False})
        self.assertEqual((k.log, self.shield.arxid), ([], set()))

    def test_while_it_creates_no_map_is_given_by_id_and_after_its_ids_are_arxs(self):
        k = self.keeper()
        self.assertTrue(k._greet_guardian(100, True)["arxid"])
        k._greet_guardian(100, True)                              # dos veces: una sola sujeción
        self.assertEqual(k.log, ["hold"])
        k._greet_guardian(100, False)
        self.assertEqual(k.log, ["hold", "again", ("modules", [(100, 50), (200, 60)]), "ids", "release"])
        k._greet_guardian(100, False)
        self.assertEqual(k.log.count("release"), 1)

    def test_a_guardian_that_never_says_it_finished(self):
        k = self.keeper()
        now = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: now[0]):
            k._greet_guardian(100, True)
            k._guardian_hold(None)
            self.assertEqual(k.log, ["hold"])
            now[0] += k.GUARD_HOLD_S
            k._guardian_hold(None)
        self.assertEqual(k.log[-1], "release")

    def test_every_map_in_use_gets_it_and_one_that_fails_does_not_stop_the_rest(self):
        bad = mock.Mock(arxid=set())
        bad.set_arxid.side_effect = OSError(errno.EPERM, "x")
        with mock.patch.object(kshield, "_live", lambda: [bad, self.shield]):
            kshield.know_arx({(100, 50)})
            self.assertFalse(kshield.knows_arx(100, 50))
        self.assertTrue(kshield.knows_arx(100, 50))
        self.assertFalse(kshield.knows_arx(100, 51))
        with mock.patch.object(kshield, "_live", list):
            self.assertTrue(kshield.knows_arx(100, 50))           # sin mapas, nada le niega nada

    def test_the_identity_map_is_not_touched_after_it_is_released(self):
        sh, wrote = kshield.ShieldMaps.__new__(kshield.ShieldMaps), []
        sh.arxid, sh.arxid_fd, sh._id_lock, sh._released = set(), 9, threading.Lock(), False
        with mock.patch.object(bpflsm, "sync_ident", lambda fd, want, have: wrote.append(fd) or set(want)):
            sh.set_arxid({(100, 50)})
            self.assertTrue(sh.has_arx(100) and not sh.has_arx(101))
            sh.release()
            sh.set_arxid({(101, 50)})
        self.assertEqual((wrote, sh.arxid), ([9], {(100, 50)}))


class TheGuardianIntroducesItself(unittest.TestCase):
    def ask(self, answers, inside=True, **kw):
        sent, clock = [], [0.0]
        answers = iter(answers)
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/arx.service" if inside else "/x"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: sent.append(req) or next(answers)), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(selfprotect.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            return selfprotect.known_to_gate(**kw), sent

    def test_it_waits_until_the_gate_knows_it(self):
        self.assertEqual(self.ask([{"arxid": False}, {"arxid": True}]), (True, [{"op": "arxid"}] * 2))
        self.assertEqual(self.ask([{"arxid": True}], creating=True), (True, [{"op": "arxid", "creating": True}]))

    def test_it_does_not_wait_for_ever(self):
        got, sent = self.ask([{"arxid": False}] * 100, wait=1.0)
        self.assertIs(got, False)
        self.assertEqual(len(sent), 5)

    def test_without_a_gate_or_outside_the_service_there_is_nothing_to_wait_for(self):
        self.assertEqual(self.ask([None]), (None, [{"op": "arxid"}]))
        self.assertEqual(self.ask([{"ok": False, "why": "unknown op"}]), (None, [{"op": "arxid"}]))
        self.assertEqual(self.ask([], inside=False), (None, []))

    def test_creating_says_when_it_starts_and_when_it_ends(self):
        for known, want in ((True, [(None, True), (0.0, False)]), (False, [(None, True), (0.0, False)]),
                            (None, [(None, True)])):
            log = []

            def ask(wait=None, creating=None, known=known, log=log):
                log.append((wait, creating))
                return known
            with mock.patch.object(selfprotect, "known_to_gate", ask):
                with contextlib.suppress(KeyError), selfprotect.creating_bpf() as got:
                    self.assertIs(got, known)
                    raise KeyError
            self.assertEqual(log, want)


class WaitingForTheGate(unittest.TestCase):
    def test_the_guard_of_the_pinned_lineage_waits_until_the_gate_is_known(self):
        known = []
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.lineage = mock.Mock(store=mock.Mock(dir_key=lambda: b"k" * 16), MAPS={})
        kc.shield = mock.Mock(has_arx=lambda pid: pid in known, fds_dict=lambda: {"arxid": 6})
        kc.off = {"i_ino": 1, "i_sb": 2, "s_dev": 3, "map_id": 4, "func_ids": {f: 9 for f, _d in kshield.PIN_GUARD.values()}}
        kc.why, kc.loaded, made = {}, {}, []
        kc._map = lambda *a: made.append(a) or 5
        kc._link = lambda name, fd: None
        with mock.patch.object(kguard.b, "map_update"), mock.patch.object(kguard.b, "prog_load", lambda *a: (8, "")), \
                mock.patch.object(kshield, "pin_guard_program", lambda off, fds, dirs: fds["arxid"] == 6 and b""):
            kc._load_pin_guard()
            self.assertEqual((made, kc.loaded), ([], {}))
            self.assertIn("gate", kc.why["pin_guard"])
            self.assertFalse(kc.retry_pin_guard())
            known.append(os.getpid())
            self.assertTrue(kc.retry_pin_guard())
            self.assertEqual(set(kc.loaded), set(kshield.PIN_GUARD))
            self.assertNotIn("pin_guard", kc.why)
            self.assertFalse(kc.retry_pin_guard())               # ya está puesta

    def check(self, known, err=errno.EPERM):
        with mock.patch.object(rootcheck, "kallsyms", lambda names, root=None: {"_stext": 1, "_etext": 2}), \
                mock.patch.object(rootcheck, "_known_to_gate", lambda: known), \
                mock.patch.object(rootcheck, "_read", lambda *a: "boot"), \
                mock.patch.object(rootcheck, "_kcore_gone", lambda st, boot, why: [{"kind": "gone"}]), \
                mock.patch.object(rootcheck.os, "open", side_effect=OSError(err, "x")):
            return rootcheck.check_kernel_text()

    def test_the_kernel_text_is_read_again_when_the_gate_knows_the_guardian(self):
        with mock.patch.dict(rootcheck._state, {"kcore": {}}):
            for _ in range(rootcheck.KCORE_WAITS):
                self.assertEqual(self.check(False), [])
                self.assertEqual(rootcheck._state["kcore"]["status"], "waiting")
            self.assertEqual(self.check(False), [{"kind": "gone"}])       # no espera para siempre
        for known, err in ((True, errno.EPERM), (None, errno.EPERM), (False, errno.ENOENT)):
            with mock.patch.dict(rootcheck._state, {"kcore": {}}):
                self.assertEqual(self.check(known, err), [{"kind": "gone"}], (known, err))


class ObjectsOfTheGuardian(unittest.TestCase):
    def test_its_ids_are_protected_with_the_gates_own_first(self):
        mg = modguard.ModGuard.__new__(modguard.ModGuard)
        mg.ids_fd, mg.ids, mg.procs, wrote = 5, set(), {(100, 50)}, set()
        calls = []

        def extra():
            calls.append(1)
            return {(modguard.OBJ_MAP, 70 + len(calls))}
        with mock.patch.object(modguard, "obj_id", lambda fd, proc="/proc/self": (modguard.OBJ_PROG, fd)), \
                mock.patch.object(modguard.b, "map_update", lambda fd, k, v: wrote.add(k)), \
                mock.patch.object(modguard.b, "map_delete", lambda fd, k: wrote.discard(k)):
            mg.protect_ids([3], now=100.0, extra=extra)
            self.assertEqual(mg.ids, {(modguard.OBJ_PROG, 3), (modguard.OBJ_MAP, 71)})
            mg.protect_ids([3], now=101.0, extra=extra)
            self.assertEqual(len(calls), 1)                          # no se relee en cada vuelta
            mg.protect_ids([3], now=101.0 + modguard.EXTRA_REFRESH_S, extra=extra)
            self.assertEqual(mg.ids, {(modguard.OBJ_PROG, 3), (modguard.OBJ_MAP, 72)})
            mg.forget_extra()                                        # el guardián acaba de crear los suyos
            mg.protect_ids([3], now=112.0, extra=extra)
            mg.procs = {(101, 51)}                                   # otro guardián
            mg.protect_ids([3], now=112.1, extra=extra)
            self.assertEqual(len(calls), 4)
            self.assertEqual(wrote, {struct.pack("<II", *i) for i in mg.ids})
            with mock.patch.object(modguard, "MAX_IDS", 1):
                mg.protect_ids([3], now=500.0, extra=extra)
            self.assertEqual(mg.ids, {(modguard.OBJ_PROG, 3)})


class WhatTheGateGuards(unittest.TestCase):
    """Los programas de lo clavado del linaje y de los árboles valiosos, ejecutados: Arx es quien está en `arxid`."""
    OFF = {"tgid": 8, "group_leader": 16, "start": 24, "start_boottime": 24, "i_ino": 8, "i_sb": 16, "s_dev": 4, "map_id": 12,
           "d_inode": 8, "d_parent": 16, "i_size": 32}
    CTX, INODE, SB, DENTRY, MAP, TASK = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000
    ARX = (900, 77)
    DIR = struct.pack("<QQ", 1234, 9)
    ONE = struct.pack("<Q", 1)

    def vm(self, pid, ticks, maps, keys, vals, tables):
        from test_0112_identidad_arx import IdentVM
        vm = IdentVM(self.OFF, {**maps, "arxid": 40}, {**keys, "arxid": 16}, {**vals, "arxid": 4}, self.TASK)
        vm.task(self.TASK, pid, ticks * bpflsm.NSEC_PER_TICK)
        vm.tables = {**tables, "arxid": {bpflsm.ident_key(*self.ARX): struct.pack("<I", 1)}}
        vm.put(self.INODE + 8, 8, 1234)
        vm.put(self.INODE + 16, 8, self.SB)
        vm.put(self.INODE + 32, 8, 500)
        vm.put(self.SB + 4, 4, 9)
        return vm

    def pin(self, pid, ticks, dirs, ino=1234):
        fds = {"pindir": 41, "pinids": 42, "pindeny": 43}
        vm = self.vm(pid, ticks, fds, {"pindir": 16, "pinids": 4, "pindeny": 4}, {k: 8 for k in fds},
                     {"pindir": {self.DIR: self.ONE}, "pinids": {struct.pack("<I", 70): self.ONE}, "pindeny": {}})
        vm.put(self.INODE + 8, 8, ino)
        vm.put(self.MAP + 12, 4, 70)
        vm.put(self.CTX, 8, self.MAP if dirs is None else self.INODE)
        got = vm.run(kshield.pin_guard_program(self.OFF, {**fds, "arxid": 40}, dirs), self.CTX)
        return got == 0, vm.tables["pindeny"]

    def test_the_pinned_lineage(self):
        for dirs in ((0,), None):
            self.assertEqual(self.pin(*self.ARX, dirs), (True, {}))
            self.assertEqual(self.pin(900, 78, dirs), (False, {struct.pack("<I", 900): self.ONE}))
        self.assertEqual(self.pin(900, 78, (0,), ino=5), (True, {}))         # otro directorio

    def test_a_valuable_tree(self):
        fds = {"vtrees": 41, "vstate": 42, "vcount": 43, "vbraked": 44}
        state = {struct.pack("<I", i): struct.pack("<Q", v) for i, v in ((0, 1), (1, 10), (2, 10 ** 12))}
        for who, want in ((self.ARX, True), ((900, 78), False)):
            vm = self.vm(*who, fds, {"vtrees": 16, "vstate": 4, "vcount": 8, "vbraked": 8},
                         {"vtrees": 4, "vstate": 8, "vcount": 16, "vbraked": 8},
                         {"vtrees": {self.DIR: struct.pack("<I", 3)}, "vstate": state,
                          "vcount": {struct.pack("<Q", 3): struct.pack("<QQ", 10 ** 15 - 5, 10)}, "vbraked": {}})
            vm.put(self.DENTRY + 8, 8, self.INODE)
            vm.put(self.CTX, 8, self.DENTRY)
            got = vm.run(kshield.valuable_program(self.OFF, {**fds, "arxid": 40}, "dentry", 0), self.CTX)
            self.assertEqual((got == 0, not vm.tables["vbraked"]), (want, want), who)


class OwnMarkProgram(unittest.TestCase):
    """ownmark: lo marcado pasa solo si su socket está apuntado; lo demás, siempre."""
    SKB, SK, COOKIE = 0x1000, 0x3000, 0xC00C1E

    def run_prog(self, mark, granted=(), sk=SK, full=True, dropped=None):
        from test_0112_identidad_arx import IdentVM
        test = self

        class VM(IdentVM):
            def helper(self, n, r):
                if n == ownmark.HELPER_SK_FULLSOCK:
                    return r[1] if full else 0
                if n == ownmark.HELPER_SOCKET_COOKIE:
                    test.assertEqual(r[1], test.SKB)
                    return test.COOKIE
                return super().helper(n, r)
        vm = VM({"tgid": 8}, {"grants": 5, "dropped": 6}, {"grants": 8, "dropped": 8}, {"grants": 4, "dropped": 8}, 0)
        vm.put(self.SKB + ownmark.SKB_SK, 8, sk)
        vm.put((self.SK if full else 0) + ownmark.SOCK_MARK, 4, mark)      # sin socket completo, nada que leer en r0
        vm.tables = {"grants": {struct.pack("<Q", c): b"\1\0\0\0" for c in granted}, "dropped": dict(dropped or {})}
        return vm.run(ownmark.program(selfnet.OWN_MARK, 5, 6), self.SKB), vm.tables["dropped"]

    def test_what_passes(self):
        self.assertEqual(self.run_prog(0), (1, {}))
        self.assertEqual(self.run_prog(selfnet.OWN_MARK + 1), (1, {}))
        self.assertEqual(self.run_prog(selfnet.OWN_MARK, granted=(self.COOKIE,)), (1, {}))
        self.assertEqual(self.run_prog(selfnet.OWN_MARK, sk=0), (1, {}))
        self.assertEqual(self.run_prog(selfnet.OWN_MARK, full=False), (1, {}))

    def test_what_is_dropped_is_counted(self):
        key = struct.pack("<Q", self.COOKIE)
        got, dropped = self.run_prog(selfnet.OWN_MARK, granted=(self.COOKIE + 1,))
        self.assertEqual((got, dropped), (0, {key: struct.pack("<Q", 1)}))
        self.assertEqual(self.run_prog(selfnet.OWN_MARK, dropped=dropped)[0], 0)


class Grants(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(ownmark._state, {"live": None, "why": None, "seen": {}})
        p.start()
        self.addCleanup(p.stop)

    def sock(self, cookie=b"C" * 8):
        s = mock.Mock(marked=[], fileno=lambda: 5)
        s.getsockopt = lambda level, opt, size: cookie if (opt, size) == (ownmark.SO_COOKIE, 8) else 1 / 0
        s.setsockopt = lambda level, opt, v: s.marked.append((opt, v))
        return s

    def mark(self, live):
        ownmark._state["live"] = live
        s = self.sock()
        with mock.patch.object(selfnet.os, "fstat", lambda fd: mock.Mock(st_ino=77)):
            selfnet._set_mark(s)
        return s.marked

    def test_a_socket_is_noted_before_it_is_marked(self):
        log = []
        self.assertEqual(self.mark(mock.Mock(grant=log.append)), [(selfnet.SO_MARK, selfnet.OWN_MARK)])
        self.assertEqual(log, [b"C" * 8])
        self.assertEqual(self.mark(None), [(selfnet.SO_MARK, selfnet.OWN_MARK)])      # sin el programa, como siempre

    def test_one_that_cannot_be_noted_goes_out_without_the_mark(self):
        self.assertEqual(self.mark(mock.Mock(grant=mock.Mock(side_effect=OSError(errno.ENOMEM, "x")))), [])

    def test_it_attaches_once_to_its_own_cgroup_and_tells_why_it_could_not(self):
        with mock.patch.object(ownmark, "Grants", mock.Mock(side_effect=OSError(errno.EPERM, "no"))) as g:
            self.assertFalse(ownmark.start("system.slice/arx.service", 5))
            self.assertIn("no", ownmark.status()["why"])
            g.side_effect = None
            self.assertTrue(ownmark.start("system.slice/arx.service", 5))
            self.assertTrue(ownmark.start("system.slice/arx.service", 5))
            self.assertEqual(g.call_args_list, [mock.call("/sys/fs/cgroup/system.slice/arx.service", 5)] * 2)
        self.assertEqual(ownmark.status(), {"active": True, "why": None})
        self.assertFalse(mock.patch.dict(ownmark._state, {"live": None}).__enter__() and ownmark.start(None, 5))

    def test_what_it_attaches_and_what_it_closes(self):
        fds, linked, closed = iter(range(10, 30)), [], []
        with mock.patch.object(ownmark.b, "map_create", lambda *a: next(fds)), \
                mock.patch.object(ownmark.b, "prog_load", lambda *a: (next(fds), "")), \
                mock.patch.object(ownmark, "_link", lambda p, c, kind: linked.append(kind) or next(fds)), \
                mock.patch.object(ownmark.b, "close_fds", lambda fds, links=(): closed.append((list(fds), list(links)))), \
                mock.patch.object(ownmark.os, "open", lambda *a: 99), mock.patch.object(ownmark.os, "close"):
            ownmark.Grants("/cg", 5).close()
            self.assertEqual(sorted(linked), [ownmark.BPF_CGROUP_INET_INGRESS, ownmark.BPF_CGROUP_INET_EGRESS])
            self.assertEqual(closed, [([10, 11, 12, 13, 14, 15], [13, 15])])
            with mock.patch.object(ownmark, "_link", side_effect=bpflsm.BpfError(1, "x")), \
                    self.assertRaises(bpflsm.BpfError):
                ownmark.Grants("/cg", 5)
            self.assertEqual(len(closed), 2)                                  # a medias, no queda nada

    def test_drops_are_told_once(self):
        got = {b"a": 3}
        ownmark._state["live"] = mock.Mock(dropped=lambda: dict(got))
        self.assertEqual([ownmark.new_drops(), ownmark.new_drops()], [3, 0])
        got.update({b"a": 5, b"b": 1})
        self.addCleanup(flowwatch._state.pop, "told_marks", None)
        flowwatch._foreign_marks.clear()
        out = flowwatch.foreign_mark_findings(now=10.0)
        self.assertEqual([(f["kind"], f["target"]) for f in out], [("own_mark_foreign", {"dropped": 3})])
        got[b"a"] = 6
        self.assertEqual(flowwatch.foreign_mark_findings(now=20.0), [])       # como mucho, uno por hora
        got[b"a"] = 7
        self.assertEqual(len(flowwatch.foreign_mark_findings(now=20.0 + 3600)), 1)


class TheOrderAtStart(unittest.TestCase):
    def test_the_guardian_notes_its_sockets_before_marking_the_first(self):
        from arx.modules import guard
        with open(guard.__file__, encoding="utf-8", newline="\n") as f:
            src = f.read()
        body = src[src.index("def run("):]
        self.assertLess(body.index("_ownmark.start("), body.index("selfnet.mark_own_sockets"))
        self.assertLess(body.index("selfnet.mark_own_sockets"), body.index("ensure_own_exemption(fresh=True)"))
        self.assertIn("with selfprotect.creating_bpf():\n            _quietly(lambda: _ownmark.start(", body)


if __name__ == "__main__":
    unittest.main()

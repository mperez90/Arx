"""0.1.2 (arxid) · Quién es Arx lo dice su identidad comprobada, y con ella se decide lo que solo Arx puede hacer: el gate
la tiene en sus mapas del núcleo, el guardián se presenta antes de necesitarla, y los sockets de Arx son los que abrió él.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import (arxprog, bpflsm, flowwatch, gate, kbrake, kguard, kshield, maintenance, modguard,  # noqa: E402
                         ownmark, rootcheck, selfnet, selfprotect, service)
from arx.modules.response import nft  # noqa: E402

GUARD, GATE = "arx.service", "arx-gate.service"


class Machine(unittest.TestCase):
    """Procesos de mentira: {pid: (padre, comienzo)}, su cgroup y el proceso principal comprobado de cada unidad."""

    def setUp(self):
        self.stat = {1: (0, 1), 100: (1, 50), 200: (1, 60), 110: (100, 500), 111: (110, 600), 300: (1, 700),
                     310: (300, 710)}
        self.mains = {GUARD: 100, GATE: 200}
        self.cgroup, self.looks, self.placed = {}, set(), {}      # …y el cgroup en que systemd tiene cada unidad
        self.runs = {}                                            # por qué no corre el programa de Arx, y solo ese
        self.now, self.systemd = 75.0, {}                # segundos desde el arranque; el proceso que nombra systemd
        for name, new in (("_stat", lambda pid: self.stat.get(pid)),
                          ("_boot_clock", lambda: self.now), ("_clk_tck", lambda: 10),
                          ("_systemd_main", lambda unit: self.systemd.get(unit)),
                          ("_main_pid", lambda unit, now=None: self.mains.get(unit)),
                          ("_identity_units", lambda: (GUARD, GATE)),
                          ("_proc_cgroup", lambda pid: self.cgroup.get(pid)),
                          ("systemd_unit_cgroup", lambda unit: self.placed.get(unit)),
                          ("_looks_like_arx", lambda pid, unit: pid in self.looks),
                          ("why_not", lambda pid, defer=False, strict=False: self.runs.get(pid))):
            p = mock.patch.object(arxprog if name == "why_not" else selfprotect, name, new)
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

    def test_a_unit_that_systemd_still_has_in_system_slice(self):
        """Instalada antes de su propio slice y aún sin volver a arrancar: vale mientras systemd la tenga ahí."""
        self.cgroup, self.looks = {300: f"/system.slice/{GUARD}"}, {300}
        del self.mains[GUARD]
        self.assertFalse(selfprotect.maybe_arx(300))
        self.placed[GUARD] = f"/system.slice/{GUARD}"
        self.assertTrue(selfprotect.maybe_arx(300))
        self.assertEqual(selfprotect._untie(GUARD, [100, 300], 100), [100, 300])
        self.placed[GUARD] = f"/arx.slice/{GUARD}"
        self.assertFalse(selfprotect.maybe_arx(300))

    def test_with_nobody_verified_nobody_is(self):
        self.mains.clear()
        self.assertFalse(any(selfprotect.is_arx(p) for p in self.stat))

    def test_a_service_knows_what_it_launched_with_its_unit_in_doubt(self):
        me = os.getpid()
        self.stat.update({me: (1, 80), 120: (me, 90), 121: (120, 95)})
        self.cgroup[me] = f"/arx.slice/{GUARD}"
        self.assertTrue(selfprotect.is_arx(120) is False, "hay un proceso principal comprobado, y es otro")
        del self.mains[GUARD]
        self.assertEqual([selfprotect.is_arx(p) for p in (me, 120, 121, 110)], [True, True, True, False])
        self.cgroup[me] = "/user.slice/x"
        self.assertFalse(selfprotect.is_arx(120))

    def test_what_an_earlier_guardian_left_running(self):
        self.stat.update({400: (1, 900), 401: (400, 950)})
        self.assertFalse(selfprotect.is_arx(400))
        selfprotect.note_launched([[400, 900, "arx-maint-1.scope"], [300, 1, "x"], [None], "x", [401]])
        self.assertEqual(list(selfprotect._launched), [(400, 900)])                     # el mismo proceso, no su número
        self.assertEqual(selfprotect.launched(), [[400, 900, "arx-maint-1.scope"]])
        self.assertTrue(selfprotect.is_arx(400) and selfprotect.is_arx(401))
        self.stat[400] = (1, 960)
        self.assertFalse(selfprotect.is_arx(400))
        self.assertEqual(selfprotect.launched(), [])
        self.stat.update({p: (1, p) for p in range(2000, 2100)})
        for some in (range(2000, 2050), range(2050, 2100)):                              # el tope es de todo lo apuntado
            selfprotect.note_launched([[p, p, "s"] for p in some])
        self.assertEqual(len(selfprotect.launched()), selfprotect.LAUNCHED_MAX)

    def test_a_service_not_verified_yet_may_be_arx(self):
        self.cgroup, self.looks = {300: f"/arx.slice/{GUARD}", 310: f"/arx.slice/{GUARD}"}, {300, 310}
        self.assertFalse(selfprotect.maybe_arx(300))     # la unidad ya tiene a su proceso principal
        del self.mains[GUARD]
        self.assertTrue(selfprotect.maybe_arx(300))
        self.assertFalse(selfprotect.maybe_arx(310))     # no lo lanzó el gestor de servicios
        self.now = 70.0 + selfprotect.MAYBE_S            # nació a los 70 s: ya tuvo tiempo de sobra
        self.assertFalse(selfprotect.maybe_arx(300))
        self.systemd[GUARD] = 300                        # el que nombra systemd, sin plazo
        self.assertTrue(selfprotect.maybe_arx(300))
        for state, may in (("inactive", False), ("failed", False), ("activating", True), ("active", True), ("deactivating", True)):
            with mock.patch.dict(selfprotect._unit_cache, data={GUARD: {"ActiveState": state}}):
                self.assertEqual(selfprotect.maybe_arx(300), may, state)      # parada, no hay nada que esperar
        for named, replaced in ((300, True), (None, False)):    # con Python actualizado después, solo el que nombra systemd
            self.systemd[GUARD], self.now = named, 71.0
            for why, may in ((None, True), (arxprog.PENDING, True), (arxprog.GONE, False), (arxprog.REPLACED, replaced),
                             ("traced by 7", False), ("environment: PYTHONPATH", False)):
                self.runs[300] = why
                with mock.patch.object(arxprog, "replaced_why", lambda pid, defer=False: None):
                    self.assertEqual(selfprotect.maybe_arx(300), may, (named, why))   # lo que dice el núcleo, conteste o no systemd
            for by, may in ((arxprog.PENDING, replaced), ("interpreter: not by its package", False)):
                self.runs[300] = arxprog.REPLACED
                with mock.patch.object(arxprog, "replaced_why", lambda pid, defer=False, by=by: by):
                    self.assertEqual(selfprotect.maybe_arx(300), may, (named, by))
        self.runs.clear()
        self.looks.discard(300)
        self.assertFalse(selfprotect.maybe_arx(300))     # ni lleva la orden de la unidad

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

    def test_nor_once_it_runs_another_program(self):
        images = {100: ("1", "2"), 200: ("3", "4")}
        with mock.patch.object(arxprog, "image", lambda pid: images.get(pid)):
            with mock.patch.object(selfprotect, "arx_identity", lambda: {(100, 50), (200, 60)}):
                selfprotect.known_identity()
            with mock.patch.object(selfprotect, "arx_identity", set):
                images[200] = ("9", "9")                 # un exec: mismo proceso, otro programa
                self.assertEqual(selfprotect.known_identity(), {(100, 50)})

    def test_the_main_process_is_known_through_a_doubt(self):
        selfprotect._main_cache[GUARD] = (100, 50, 0.0)
        with mock.patch.object(selfprotect, "arx_identity", lambda: {(100, 50), (200, 60)}):
            selfprotect.known_identity()
        self.mains.clear()
        with mock.patch.object(selfprotect, "arx_identity", set):
            self.assertEqual((selfprotect.known_main(GUARD), selfprotect.known_main("arx-dnsearly.service")), (100, None))
            self.stat[100] = (1, 51)
            self.assertIsNone(selfprotect.known_main(GUARD))

    def test_a_doubt_does_not_take_from_arx_what_was_already_its_own(self):
        from arx.modules import smbprobe
        given = []
        with mock.patch.dict(smbprobe._live, ident=5, ident_keys=set()), \
                mock.patch.object(bpflsm, "sync_ident", lambda fd, want, have: given.append(set(want)) or set(want)):
            with mock.patch.object(selfprotect, "arx_identity", lambda: {(100, 50), (200, 60)}):
                smbprobe._fill_ident()
            with mock.patch.object(selfprotect, "arx_identity", lambda: {(200, 60)}):       # una duda sobre la otra unidad
                self.assertEqual(smbprobe._fill_ident(), {(100, 50), (200, 60)})
        self.assertEqual(given, [{(100, 50), (200, 60)}] * 2)

    def test_in_its_cgroup_and_with_its_parent_there_counts_in_the_sample_without_identity(self):
        from arx.modules import baseline, proctable
        self.stat[120] = (100, 40)                       # más viejo que quien lleva ahora el número de su padre
        with mock.patch.object(proctable, "stat_fields", lambda pid: ["S", str(self.stat[pid][0])]), \
                mock.patch.object(proctable, "cgroup_text", lambda pid: f"0::/arx.slice/{GUARD}\n"):
            self.assertEqual([baseline._launched_by_arx(p) for p in (110, 111, 120, 310, 100)], [True, True, False, False, False])

    def test_whose_objects_the_gate_guards(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        with mock.patch.object(modguard, "objects_of", lambda pid: {(modguard.OBJ_MAP, pid)}):
            self.assertEqual(k._guardian_objects(), {(modguard.OBJ_MAP, 100)})
            self.mains.clear()
            self.assertEqual(k._guardian_objects(), set())
            k.sec = types.SimpleNamespace(ids={"intents": 21, "store": 149, "gone": 0})    # fijados: nadie los tiene abiertos
            self.assertEqual(k._guardian_objects(), {(modguard.OBJ_MAP, 21), (modguard.OBJ_MAP, 149)})

    def test_between_candidates_the_one_in_the_unit(self):
        self.cgroup = {300: "/user.slice/x", 100: f"/arx.slice/{GUARD}", 310: "/user.slice/x"}
        with mock.patch.object(selfprotect, "_registered", lambda pid, unit: pid == 310):
            self.assertEqual(selfprotect._untie(GUARD, [100, 300], 100), [100])
            self.assertEqual(selfprotect._untie(GUARD, [100, 300], 300), [100, 300])     # el que nombra systemd, sigue
            self.assertEqual(selfprotect._untie(GUARD, [100, 310], 100), [100, 310])     # y el que ya estaba comprobado
            self.assertEqual(selfprotect._untie(GUARD, [300, 301], 1), [301])            # de 301 no se sabe su cgroup
            self.cgroup[301] = "/user.slice/x"
            self.assertEqual(selfprotect._untie(GUARD, [300, 301], 1), [300, 301])       # nadie en ella: como antes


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

    def test_a_parent_younger_than_its_child_is_another_process(self):
        self.stat[310] = (300, 690)                                    # el 300 de ahora nació a los 700
        self.assertFalse(service.runs_unit(310, "system.slice/arx-learn.service"))
        self.assertEqual(self.asked, [])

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
        self.cgroup, self.looks = {300: f"/arx.slice/{GUARD}"}, {300}
        self.assertEqual(gate._arx_proc(200, "system.slice/arx-gate.service"), "arx")
        self.assertEqual(gate._arx_proc(300, "system.slice/arx.service"), "maybe")
        self.assertIsNone(gate._arx_proc(310, "system.slice/arx.service"))
        self.assertIsNone(gate._arx_proc(200, "system.slice/cron.service"))
        self.assertIsNone(gate._arx_proc(200, None))


class ADocumentDestroyed(unittest.TestCase):
    """gate.data_write: a lo que es de Arx no se le mira; a lo que se está comprobando no se le para, pero consta."""

    def write(self, ours):
        w = gate.Gate.__new__(gate.Gate)
        w.stopped_pids, w.destroyed, w.halted = set(), {}, []
        w.counts = {"destroyed_stop": 0}
        w._halt = lambda pid, start: w.halted.append(pid) or True
        w._stop_spawner = lambda *a, **kw: w.halted.append("spawner") or "padre"
        w.queue, w.written = [], threading.Event()
        from arx.modules import ransomware
        uid = os.getuid()
        paths = iter(f"/srv/{i}.pdf" for i in range(9))
        with mock.patch.object(gate, "_fd_path", lambda fd: next(paths)), \
                mock.patch.object(ransomware, "destroyed_head", lambda p, h: True), \
                mock.patch.object(gate.os, "pread", lambda *a: b"x"), \
                mock.patch.object(gate.os, "fstat", lambda fd: mock.Mock(st_uid=uid)), \
                mock.patch.object(gate, "who", lambda pid: {"cgroup": "system.slice/arx.service"}), \
                mock.patch.object(gate, "_arx_proc", lambda pid, cg: ours), \
                mock.patch.object(gate, "_start_of", lambda pid: 5), \
                mock.patch.object(gate.os, "readlink", lambda p: "/usr/bin/python3"), \
                mock.patch("builtins.open", mock.mock_open(read_data=f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n")), \
                mock.patch.object(gate, "_protected", lambda exe, pid: False):
            for pid in (700, 701):
                w.data_write(3, pid, now=1.0)
        return w

    def test_whose(self):
        w = self.write("arx")
        self.assertEqual((w.halted, w.queue, w.destroyed), ([], [], {}))
        w = self.write("maybe")
        self.assertEqual((w.halted, w.stopped_pids, [(r["pid"], r["stopped"]) for r in w.queue]), ([], set(), [(701, False)]))
        w = self.write(None)
        self.assertEqual((w.halted, [(r["pid"], r["stopped"], r["parent"]) for r in w.queue]),
                         ([701, "spawner"], [(701, True, "padre")]))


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
                         protect_ids=lambda fds, extra=None, shared=(): k.log.append("ids"), hold_attempts=lambda: [],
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
        self.assertEqual(k._greet_guardian(100), {"ok": True, "arxid": True, "launched": []})
        self.assertEqual(self.shield.arxid, {(100, 50), (200, 60)})
        self.assertIn(("modules", [(100, 50), (200, 60)]), k.log)

    def test_it_says_so_only_if_it_is_in_the_maps(self):
        self.shield.set_arxid = lambda ids: None                   # el núcleo no lo admitió
        self.assertEqual(self.keeper()._greet_guardian(100), {"ok": True, "arxid": False, "launched": []})

    def test_the_gate_is_always_in_its_own_maps(self):
        self.stat[os.getpid()] = (1, 60)
        self.mains.clear()                                         # la identidad de su unidad, en duda
        me = (os.getpid(), 60)
        self.assertEqual(kshield.arx_ids(), {me})
        self.keeper()._sync_identity()
        self.assertEqual(self.shield.arxid, {me})
        made = []
        with mock.patch.object(bpflsm, "map_create", lambda *a: len(made) or 5), \
                mock.patch.object(bpflsm, "map_update", lambda *a: None), \
                mock.patch.object(bpflsm, "sync_ident", lambda fd, want, have: made.append(want) or set(want)):
            sh = kshield.ShieldMaps()
        self.addCleanup(sh.release)
        self.assertEqual((made, sh.arxid), ([{me}], {me}))         # nacen con ella
        with mock.patch.object(selfprotect, "known_identity", side_effect=OSError):
            self.assertEqual(kshield.arx_ids(), set())

    def test_what_the_guardian_launched_is_noted_and_told_to_the_next(self):
        self.stat[400] = (1, 900)
        k = self.keeper()
        self.assertEqual(k._greet_guardian(100, {"launched": [[400, 900, "s"]]})["launched"], [[400, 900, "s"]])
        self.assertEqual(k.log, [])                                # apuntarlo no repasa el guardián de módulos
        self.assertTrue(selfprotect.is_arx(400))
        selfprotect._launched.clear()                              # nadie más apunta nada
        k._greet_guardian(300, {"launched": [[400, 900, "s"]]})
        self.assertEqual(selfprotect.launched(), [])

    def test_the_links_of_the_guardian(self):
        k, taken = self.keeper(), []
        self.cgroup[100] = f"/arx.slice/{GUARD}"
        k._own_links = mock.Mock(take=lambda *a: taken.append(a) or k.log.append("take"))
        with mock.patch.object(modguard, "objects_of", lambda pid: {(modguard.OBJ_LINK, 7), (modguard.OBJ_PROG, 8)}):
            k._greet_guardian(100, {"own": {"links": [7, 9], "active": True, "why": None}})
            self.assertEqual(taken, [([7, 9], f"/sys/fs/cgroup/arx.slice/{GUARD}", {7})])
            self.assertEqual(k.log, ["hold", "take", "ids", "release"])       # sus ids, entre los de Arx
            self.assertEqual(k.own_sockets, {"active": True, "why": None})
            k._greet_guardian(100, {"own": {"links": [], "active": False, "why": "x"}})
            self.assertEqual((len(taken), k.own_sockets), (1, {"active": False, "why": "x"}))
            k._greet_guardian(300, {"own": {"links": [7], "active": True}})
            self.assertEqual((len(taken), k.own_sockets["active"]), (1, False))
        del k._arx_fds
        k.sg = k.bt = k.kc = k.extra_fds = None
        k.mg.own_fds = lambda: [1]
        k._own_links = mock.Mock(fds=lambda: [40, 41])
        self.assertEqual(k._arx_fds(), [1, 40, 41])

    def test_an_introduction_without_creating_does_not_let_go_for_another(self):
        k = self.keeper()
        k._greet_guardian(100, {"creating": True})
        k._greet_guardian(100)
        k._greet_guardian(100, {"own": {"links": [], "active": True}})
        self.assertNotIn("release", k.log)

    def test_nobody_else_is_introduced(self):
        k = self.keeper()
        for pid in (300, 110, None, 999):
            self.assertEqual(k._greet_guardian(pid), {"ok": False, "why": "guardian", "arxid": False})
        self.assertEqual((k.log, self.shield.arxid), ([], set()))

    def test_while_it_creates_no_map_is_given_by_id_and_after_its_ids_are_arxs(self):
        k = self.keeper()
        self.assertTrue(k._greet_guardian(100, {"creating": True})["arxid"])
        k._greet_guardian(100, {"creating": True})                # dos veces: una sola sujeción
        self.assertEqual(k.log, ["hold"])
        k._greet_guardian(100, {"creating": False})
        self.assertEqual(k.log, ["hold", "again", ("modules", [(100, 50), (200, 60)]), "ids", "release"])
        k._greet_guardian(100, {"creating": False})
        self.assertEqual(k.log.count("release"), 1)

    def test_a_guardian_that_never_says_it_finished(self):
        k = self.keeper()
        now = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: now[0]):
            k._greet_guardian(100, {"creating": True})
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
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx.service" if inside else "/x"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"), \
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

    def test_the_last_one_that_creates_is_the_one_that_ends(self):
        log = []
        with mock.patch.object(selfprotect, "known_to_gate", lambda wait=None, creating=None: log.append(creating) or True):
            a, b = selfprotect.creating_bpf(), selfprotect.creating_bpf()
            a.__enter__()
            b.__enter__()
            a.__exit__(None, None, None)
            self.assertEqual(log, [True, True])
            b.__exit__(None, None, None)
        self.assertEqual(log, [True, True, False])

    def test_what_it_launches_is_told_without_waiting(self):
        done, sent = threading.Event(), []
        with mock.patch.object(selfprotect, "_stat", lambda pid: {400: (1, 9)}.get(pid)), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: sent.append(req) or done.set()), \
                mock.patch.dict(selfprotect._launched, clear=True):
            selfprotect.tell_launched(400, "arx-maint-1.scope")
            selfprotect.tell_launched(401, "ya no está")
            self.assertEqual(selfprotect.launched(), [[400, 9, "arx-maint-1.scope"]])
            self.assertTrue(done.wait(5))
        self.assertEqual(sent[0], {"op": "arxid", "launched": [[400, 9, "arx-maint-1.scope"]]})

    def test_the_links_go_with_what_is_running(self):
        sent = []
        with mock.patch.object(selfprotect, "_stat", lambda pid: {400: (1, 9), 401: (1, 8)}.get(pid)), \
                mock.patch.object(selfprotect, "ask_gate",
                                  lambda req, timeout=3.0: sent.append(req) or {"launched": [[401, 8, "t"]]}), \
                mock.patch.dict(selfprotect._launched, {(400, 9): "s"}, clear=True):
            selfprotect.hand_own_links([7, 9], {"active": True, "why": None})
            self.assertEqual(selfprotect.launched(), [[400, 9, "s"], [401, 8, "t"]])    # y lo del anterior, de vuelta
        self.assertEqual(sent, [{"op": "arxid", "own": {"links": [7, 9], "active": True, "why": None},
                                 "launched": [[400, 9, "s"]]}])

    def test_maintenance_tells_what_it_puts_in_its_slice(self):
        told = []
        with mock.patch.object(maintenance, "_scope_launch", lambda argv, cwd, env: (["systemd-run", *argv], "s1.scope")), \
                mock.patch.object(maintenance.subprocess, "Popen", lambda *a, **kw: mock.Mock(pid=400)), \
                mock.patch.object(selfprotect, "_cg_text", side_effect=FileNotFoundError), \
                mock.patch.object(selfprotect, "tell_launched", lambda pid, scope: told.append((pid, scope))):
            for inside in (True, False):
                with mock.patch.object(maintenance, "_in_arx_service", lambda inside=inside: inside):
                    p = maintenance.Popen(["dpkg", "-i", "x.deb"])
                    p._release()
        self.assertEqual(told, [(400, "s1.scope")])


class WaitingForTheGate(unittest.TestCase):
    def test_the_guard_of_the_pinned_lineage_waits_until_the_gate_is_known(self):
        known = []
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.lineage = mock.Mock(store=mock.Mock(dir_key=lambda: b"k" * 16), map_fds=lambda: [])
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
            with mock.patch.object(modguard, "MAX_IDS", 1 + modguard.IDS_KEPT_FREE):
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



class OwnMarkProgram(unittest.TestCase):
    """ownmark: lo marcado pasa solo si su socket está apuntado; lo demás, siempre."""
    SKB, SK, COOKIE = 0x1000, 0x3000, 0xC00C1E

    def run_prog(self, mark, granted=(), sk=SK, full=True, dropped=None, packet=0):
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
        vm.put(self.SKB + ownmark.SKB_MARK, 4, packet)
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
        got, dropped = self.run_prog(selfnet.OWN_MARK, dropped=dropped)
        self.assertEqual((got, dropped), (0, {key: struct.pack("<Q", 2)}))

    def test_what_the_rule_let_through_is_judged_by_the_packet(self):
        """La regla pone la marca en el paquete: quitarla del socket después no cambia lo que se juzga."""
        key = struct.pack("<Q", self.COOKIE)
        self.assertEqual(self.run_prog(0, packet=selfnet.OWN_MARK), (0, {key: struct.pack("<Q", 1)}))
        self.assertEqual(self.run_prog(0, packet=selfnet.OWN_MARK, granted=(self.COOKIE,)), (1, {}))
        self.assertEqual(self.run_prog(0, packet=selfnet.OWN_MARK + 1), (1, {}))

    def test_a_dropped_socket_stays_dropped(self):
        key = struct.pack("<Q", self.COOKIE)
        for kw in ({"mark": 0}, {"mark": selfnet.OWN_MARK, "granted": (self.COOKIE,)}):
            self.assertEqual(self.run_prog(**kw, dropped={key: struct.pack("<Q", 4)}), (0, {key: struct.pack("<Q", 5)}))


class Grants(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(ownmark._state, {"live": None, "why": None, "seen": {}, "earlier": [], "ran": False,
                                             "told": None, "rule": None})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(selfnet._opened.clear)

    def sock(self, cookie=b"C" * 8, protocol=socket.IPPROTO_TCP):
        s = mock.Mock(marked=[])

        def get(level, opt, size=None):
            self.assertEqual(level, socket.SOL_SOCKET)
            return {(ownmark.SO_COOKIE, 8): cookie, (ownmark.SO_PROTOCOL, None): protocol}[(opt, size)]
        s.getsockopt = get
        s.setsockopt = lambda level, opt, v: s.marked.append((opt, v))
        return s

    def mark(self, live, **kw):
        ownmark._state["live"] = live
        s = self.sock(**kw)
        selfnet._set_mark(s)
        return s.marked

    def test_a_socket_is_noted_before_it_is_marked(self):
        log = []
        self.assertEqual(self.mark(mock.Mock(grant=log.append)), [(selfnet.SO_MARK, selfnet.OWN_MARK)])
        self.assertEqual(log, [b"C" * 8])
        self.assertTrue(selfnet.opened(int.from_bytes(b"C" * 8, sys.byteorder)))
        self.assertEqual(self.mark(None), [])                          # sin el programa, como los de cualquiera

    def test_not_while_an_earlier_one_is_attached(self):
        log = []
        ownmark._state["earlier"] = [12]
        self.assertEqual((self.mark(mock.Mock(grant=log.append)), log), ([], []))

    def test_an_mptcp_socket_goes_out_without_the_mark(self):
        log = []
        self.assertEqual(self.mark(mock.Mock(grant=log.append), protocol=ownmark.IPPROTO_MPTCP), [])
        self.assertEqual(log, [])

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
            ownmark._state["live"] = None
            self.assertFalse(ownmark.start(None, 5))
        self.assertEqual(ownmark.status(), {"active": False, "why": ownmark.NO_CGROUP})
        self.assertTrue(ownmark.ran())

    def test_it_marks_only_when_no_earlier_one_is_left(self):
        """Entrega los suyos al gate, que suelta los de antes; si queda alguno enganchado, aún no se marca."""
        log, left = [], [[12], []]
        ownmark._state["live"] = mock.Mock(link_ids=lambda: [7, 9], earlier=lambda: log.append("look") or left.pop(0))
        hand = lambda ids, st: log.append((ids, st["active"], st["why"]))      # noqa: E731
        self.assertFalse(ownmark.settle(hand))
        self.assertEqual(log, [([7, 9], True, None), "look", ([7, 9], False, "an earlier one is still attached")])
        self.assertTrue(ownmark.attached())
        log.clear()
        self.assertTrue(ownmark.settle(hand))
        self.assertEqual([x[1] for x in log if x != "look"], [False, True])
        ownmark._state["live"].earlier = mock.Mock(side_effect=OSError(errno.EPERM, "x"))
        self.assertFalse(ownmark.settle())                                     # no se sabe: como si quedara
        ownmark._state["live"] = None
        log.clear()
        self.assertFalse(ownmark.settle(hand))
        self.assertEqual(log[0][:2], ([], False))                              # el gate también sabe que no hay

    def test_which_ones_are_earlier(self):
        g = ownmark.Grants.__new__(ownmark.Grants)
        g.dir, g.progs = "/cg", [31, 32]
        ids = {31: 5, 32: 6}
        query = {ownmark.BPF_CGROUP_INET_EGRESS: [5, 70, 71, 72], ownmark.BPF_CGROUP_INET_INGRESS: [6, 73]}

        def name(pid):
            if pid in (72, 73):
                raise bpflsm.BpfError(errno.ENOENT if pid == 72 else errno.EPERM, "x")
            return {70: b"arx_own_out", 71: b"sd_fw_egress"}[pid]
        with mock.patch.object(ownmark, "_open_cgroup", lambda d: 99), mock.patch.object(ownmark.os, "close"), \
                mock.patch.object(ownmark.b, "obj_info", lambda fd, size: struct.pack("<II", 8, ids[fd])), \
                mock.patch.object(ownmark, "_query", lambda fd, kind: query[kind]), \
                mock.patch.object(ownmark, "_prog_name", name):
            self.assertEqual(g.earlier(), [70, 73])        # el de otro (71), el que se fue (72); el que no se sabe, sí

    def test_it_is_told_once_for_each_reason(self):
        self.assertEqual(ownmark.findings(), [])           # no es el guardián
        ownmark._state.update(ran=True, why="BpfError: no")
        self.assertEqual([f["kind"] for f in ownmark.findings()], ["kernel_shield_degraded"])
        self.assertEqual(ownmark.findings(), [])
        ownmark._state.update(live=mock.Mock(), why=None, rule=False)
        self.assertIn("nftables", ownmark.findings()[0]["detail"])
        ownmark.note_rule(True)
        self.assertEqual((ownmark.findings(), ownmark.status()), ([], {"active": True, "why": None}))
        ownmark._state.update(live=None, why=ownmark.NO_CGROUP)
        for service_, n in ((False, 0), (True, 1)):        # a mano, en una sesión, no tiene por qué
            with mock.patch.object(ownmark, "_is_a_service", lambda service_=service_: service_):
                self.assertEqual(len(ownmark.findings()), n)

    def test_what_doctor_says(self):
        from arx.modules import doctor
        for st, status, said in ((None, doctor.OK, "guardián"), ({"active": True, "why": None}, doctor.OK, "por delante"),
                                 ({"active": False, "why": "BpfError: no"}, doctor.WARN, "BpfError: no"),
                                 ({"active": False, "why": ownmark.NO_CGROUP}, doctor.WARN, "cgroup v2")):
            with mock.patch.object(selfprotect, "ask_gate", lambda req, st=st: {"own_sockets": st}):
                c = doctor.check_own_sockets({})
            self.assertEqual((c["status"], said in c["detail"], bool(c["fix"])), (status, True, status == doctor.WARN), st)
        self.assertIn(("own_sockets", doctor.check_own_sockets), doctor.CHECKS)

    def test_the_rule_and_the_program_go_together(self):
        table = 'table inet arx {\n chain input {\n }\n chain output {\n }\n}\n'
        cg, ran = "system.slice/arx.service", []
        with mock.patch.object(nft._base, "_is_linux_root", lambda: True), mock.patch.object(nft, "_nft_available", lambda: True), \
                mock.patch.object(selfnet, "own_cgroup", lambda: cg), \
                mock.patch.object(nft.runcmd, "run", lambda *a, **kw: mock.Mock(stdout="")), \
                mock.patch.object(nft, "_run_nft_cmds", lambda cmds: ran.append([" ".join(c) for c in cmds]) or took[0]):
            took = [True]
            self.assertTrue(nft.ensure_own_exemption(table))
            self.assertEqual(ran, [])                      # una orden de `arx`: no la toca
            ownmark._state.update(ran=True, live=mock.Mock())
            nft.ensure_own_exemption(table)
            self.assertEqual(len(ran[0]), 2)
            self.assertTrue(all("meta mark set" in c for c in ran[0]) and ownmark._state["rule"])
            took[0] = False
            nft.ensure_own_exemption(table)
            self.assertFalse(ownmark.status()["active"])
            ran.clear()
            ownmark._state.update(live=None, ran=False)
            rule = f'socket cgroupv2 level 2 "{cg}" socket mark 0x000030a5 meta mark set 0x000030a5 accept'
            full = table.replace("input {\n", "input {\n  " + rule + " # handle 7\n")
            with mock.patch.object(nft.runcmd, "run", lambda argv, **kw: mock.Mock(stdout=full if argv[-1] == "input" else "")):
                self.assertTrue(nft.ensure_own_exemption(full))
                self.assertEqual(ran, [])                  # la que puso el guardián sigue: esta orden no es él
                ownmark._state.update(ran=True)
                nft.ensure_own_exemption(full)
            self.assertEqual(ran, [["nft delete rule inet arx input handle 7"]])      # sin el programa, fuera

    def test_the_map_of_cookies(self):
        made = []
        with mock.patch.object(ownmark.b, "map_create", lambda *a: made.append(a) or 5), \
                mock.patch.object(ownmark, "_open_cgroup", side_effect=OSError), mock.patch.object(ownmark.b, "close_fds"), \
                mock.patch.object(ownmark, "_cpus", lambda: 4), self.assertRaises(OSError):
            ownmark.Grants("/cg", 5)
        self.assertEqual([(a[2], a[4]) for a in made], [(ownmark.GRANTS_MAX, ownmark.BPF_MAP_TYPE_LRU_HASH),
                                                        (ownmark.DROPPED_MAX, ownmark.BPF_MAP_TYPE_LRU_HASH)])
        made.clear()
        with mock.patch.object(ownmark.b, "map_create", lambda *a: made.append(a) or 5), \
                mock.patch.object(ownmark, "_open_cgroup", side_effect=OSError), mock.patch.object(ownmark.b, "close_fds"), \
                mock.patch.object(ownmark, "_cpus", lambda: 128), self.assertRaises(OSError):
            ownmark.Grants("/cg", 5)
        self.assertEqual(made[0][2], 128 * ownmark.LRU_PER_CPU)

    def test_what_it_attaches_and_what_it_closes(self):
        fds, linked, closed = iter(range(10, 30)), [], []
        with mock.patch.object(ownmark.b, "map_create", lambda *a: next(fds)), \
                mock.patch.object(ownmark.b, "prog_load", lambda *a: (next(fds), "")), \
                mock.patch.object(ownmark, "_link", lambda p, c, kind: linked.append(kind) or next(fds)), \
                mock.patch.object(ownmark.b, "close_fds", lambda fds, links=(): closed.append((list(fds), list(links)))), \
                mock.patch.object(ownmark, "_open_cgroup", lambda d: 99), mock.patch.object(ownmark.os, "close"):
            ownmark.Grants("/cg", 5).close()
            self.assertEqual(sorted(linked), [ownmark.BPF_CGROUP_INET_INGRESS, ownmark.BPF_CGROUP_INET_EGRESS])
            self.assertEqual(closed, [([10, 11, 12, 13, 14, 15], [13, 15])])
            with mock.patch.object(ownmark, "_link", side_effect=bpflsm.BpfError(1, "x")), \
                    self.assertRaises(bpflsm.BpfError):
                ownmark.Grants("/cg", 5)
            self.assertEqual(len(closed), 2)                                  # a medias, no queda nada

    def test_each_sweep_says_that_the_mark_is_not_in_place(self):
        ownmark._state.update(ran=True, live=None, why="BpfError: no", told=None)
        self.addCleanup(flowwatch._state.pop, "told_marks", None)
        flowwatch._foreign_marks.clear()
        (f,) = flowwatch.foreign_mark_findings(now=10.0)
        self.assertEqual((f["kind"], f["fp_key"], "BpfError: no" in f["detail"]),
                         ("kernel_shield_degraded", "kernel_shield_degraded|ownmark", True))
        self.assertEqual(flowwatch.foreign_mark_findings(now=20.0), [])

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


class TheGateHoldsItsLinks(unittest.TestCase):
    """ownmark.LinkHold: los enlaces del guardián siguen puestos mientras arranca el siguiente."""
    CG, INO = "/sys/fs/cgroup/system.slice/arx.service", 55

    def setUp(self):
        self.links = {7: self.INO, 9: self.INO, 17: self.INO, 19: self.INO, 30: 66}      # enlace → cgroup
        self.kind, self.names, self.closed = ownmark.BPF_LINK_TYPE_CGROUP, {}, []
        self.opened = {}

        def sys_(cmd, attr):
            i = struct.unpack_from("<I", attr)[0]
            if cmd == ownmark.BPF_LINK_GET_FD_BY_ID and i not in self.links:
                raise bpflsm.BpfError(errno.ENOENT, "x")
            fd = {ownmark.BPF_LINK_GET_FD_BY_ID: 1000, bpflsm.BPF_PROG_GET_FD_BY_ID: 2000,
                  bpflsm.BPF_MAP_GET_FD_BY_ID: 3000}[cmd] + i
            return fd

        def info(fd, size=88):
            if fd < 2000:
                return struct.pack("<IIIIQ", self.kind, fd - 1000, fd - 1000 + 100, 0, self.links.get(fd - 1000, 0)).ljust(size, b"\0")
            return b"\0" * 64 + self.names.get(fd - 2000, b"arx_own_out").ljust(16, b"\0")
        for obj, name, new in ((ownmark.b, "_sys", sys_), (ownmark.b, "obj_info", info),
                               (ownmark.b, "prog_map_ids", lambda fd: [1, 2]),
                               (ownmark.b, "close_fds", lambda fds, links=(): self.closed.append(list(fds))),
                               (selfprotect, "_cg_stat", lambda p: mock.Mock(st_ino=self.INO if p == self.CG else 1))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.h = ownmark.LinkHold()

    def test_the_new_ones_first_and_then_the_old_ones_go(self):
        self.assertTrue(self.h.take([7, 9], self.CG, {7, 9}))
        self.assertEqual(sorted(self.h.held), [7, 9])
        self.assertEqual(sorted(self.h.fds()), sorted([1007, 2107, 3001, 3002, 1009, 2109, 3001, 3002]))
        self.assertEqual(self.closed, [])
        self.assertTrue(self.h.take([7, 9], self.CG, {7, 9}))                      # los mismos: no se abren otra vez
        self.assertEqual(self.closed, [])
        self.assertTrue(self.h.take([17, 19], self.CG, {17, 19}))
        self.assertEqual((sorted(self.h.held), [c[0] for c in self.closed]), ([17, 19], [1007, 1009]))

    def test_only_links_the_guardian_has_in_its_cgroup_with_these_programs(self):
        self.h.take([7, 9], self.CG, {7, 9})
        for ids, theirs in (([17, 19], {17}), ([17, 30], {17, 30}), ([17, 99], {17, 99}), ([], set()), (["a"], set())):
            self.assertFalse(self.h.take(ids, self.CG, theirs), ids)
            self.assertEqual(sorted(self.h.held), [7, 9])                          # los de antes siguen
        self.names[117] = b"other"
        self.assertFalse(self.h.take([17, 19], self.CG, {17, 19}))
        self.kind = 5
        self.assertFalse(self.h.take([19], self.CG, {19}))
        self.assertFalse(self.h.take([7], "/sys/fs/cgroup/otro", {7}) and self.h.held.get(7) is None)

    def test_those_whose_cgroup_is_gone_are_let_go(self):
        self.h.take([7, 9], self.CG, {7, 9})
        self.links[7] = 0
        self.h.tidy()
        self.assertEqual((sorted(self.h.held), [c[0] for c in self.closed]), ([9], [1007]))
        self.h.close()
        self.assertEqual(self.h.fds(), [])


class WithoutThoseFields(unittest.TestCase):
    """Un núcleo cuyo BTF no trae con qué decir quién es Arx."""

    def btf(self, missing):
        ids = iter(range(8, 9000, 8))
        got = {}
        return mock.Mock(KIND_FUNC=12, types=[], member=lambda s, f: None if f in missing else got.setdefault((s, f), next(ids)),
                         find=lambda kind, name: None if name == "vfs_mkdir" else 5, data=None)

    def test_modguard_needs_them(self):
        params = {"bpf_lsm_kernel_read_file": ["file", "id"], "bpf_lsm_kernel_load_data": ["id"], "bpf_lsm_bpf": ["cmd", "attr"]}
        with mock.patch.object(kbrake, "func_params", lambda btf, f: params.get(f)):
            self.assertIsNotNone(modguard.offsets(self.btf(())))
            self.assertIsNotNone(modguard.offsets(self.btf(("start_boottime",))))          # se llamó real_start_time
            for missing in (("group_leader",), ("start_boottime", "real_start_time")):
                self.assertIsNone(modguard.offsets(self.btf(missing)), missing)

    def test_the_earlier_name_of_when_it_started(self):
        with mock.patch.object(kbrake, "func_params", lambda btf, f: []):
            self.assertIsNotNone(kguard.offsets(self.btf(("start_boottime",)))["start_boottime"])

    def test_kshield_says_so(self):
        off = {"group_leader": 16, "start_boottime": 24}
        with mock.patch.object(kshield.vitals, "swallowed") as said:
            self.assertTrue(kshield._arx_itself(off, {"arxid": 5}, -16, "yes"))
            self.assertEqual(kshield._arx_itself(off, {}, -16, "yes"), [])
            said.assert_not_called()
            self.assertEqual(kshield._arx_itself({**off, "start_boottime": None}, {"arxid": 5}, -16, "yes"), [])
            said.assert_called_once()


class TheOrderAtStart(unittest.TestCase):
    def test_the_guardian_notes_its_sockets_before_marking_the_first(self):
        from arx.modules import guard
        with open(guard.__file__, encoding="utf-8", newline="\n") as f:
            src = f.read()
        body = src[src.index("def run("):]
        self.assertLess(body.index("_own_sockets(first=True)"), body.index("selfnet.mark_own_sockets"))
        self.assertIn("_quietly(_own_sockets, None)", src)

    def test_what_it_does_at_start_and_on_each_sweep(self):
        from arx.modules import guard, response
        log, on, now = [], {"attached": False, "active": False}, [1000.0]

        @contextlib.contextmanager
        def creating():
            log.append("creating")
            yield
            log.append("created")
        with mock.patch.object(selfprotect, "creating_bpf", creating), mock.patch.object(guard.time, "monotonic", lambda: now[0]), \
                mock.patch.object(ownmark, "start", lambda cg, mark: log.append("start") or on.update(attached=True)), \
                mock.patch.object(ownmark, "settle", lambda hand: log.append("settle") or on.update(active=on["attached"] and alone[0])), \
                mock.patch.object(ownmark, "attached", lambda: on["attached"]), \
                mock.patch.object(ownmark, "active", lambda: on["active"]), \
                mock.patch.object(ownmark, "status", lambda: {"active": on["active"] and rule[0], "why": None}), \
                mock.patch.object(ownmark, "ran", lambda: ran[0]), \
                mock.patch.object(response, "ensure_own_exemption", lambda fresh=False: log.append("rule")), \
                mock.patch.object(guard, "_own_rule_at", [float("-inf")]):
            rule, ran, alone = [True], [False], [True]
            guard._own_sockets()
            self.assertEqual(log, [])                       # no es el guardián
            guard._own_sockets(first=True)
            self.assertEqual(log, ["creating", "start", "created", "settle", "rule"])
            ran[0] = True
            log.clear()
            guard._own_sockets()
            self.assertEqual(log, ["settle"])               # ya está puesto y vale
            rule[0] = False                                 # la regla no la toma nftables: otra vez a los 10 min
            for passed, want in ((10.0, ["settle", "rule"]), (10.0, ["settle"]), (600.0, ["settle", "rule"])):
                now[0] += 1000.0 if passed == 10.0 and want[-1] == "rule" else passed
                log.clear()
                guard._own_sockets()
                self.assertEqual(log, want)
            rule[0] = True
            guard._own_sockets()
            for alone[0], want in ((False, ["settle", "rule"]), (False, ["settle"]), (True, ["settle", "rule"])):
                log.clear()                                 # deja de valer, o vuelve a valer: la regla, en ese barrido
                guard._own_sockets()
                self.assertEqual(log, want)


if __name__ == "__main__":
    unittest.main()

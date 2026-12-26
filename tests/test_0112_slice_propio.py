"""0.1.2 · S1: las unidades de Arx en su propio slice de primer nivel (arx.slice).

  · sus unidades cuelgan de arx.slice, y el slice no tiene topes: los de cada unidad bastan;
  · los topes de arx.slice los guarda el núcleo como los de sus unidades (ROLE_LIMITS), y kill/freeze como Arx;
  · una unidad que aún corre en system.slice (instalada antes y sin volver a arrancar) se reconoce solo mientras systemd
    la tiene ahí, y sus ficheros se guardan donde está;
  · los drop-ins de arx.slice (set-property, uno en su .d) se quitan como los de las unidades."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, gate, selfprotect, service  # noqa: E402

GATE = "arx-gate.service"


class _Tree(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sl")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.root = os.path.join(self.d, "cg")
        self.arx = os.path.join(self.root, "arx.slice")
        self.legacy = os.path.join(self.root, "system.slice")
        for d in (self.root, self.arx, self.legacy):
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        for name in bpflsm.CG_ATTR_FILES + bpflsm.CG_ACTION_FILES:
            open(os.path.join(self.arx, name), "w").close()
            open(os.path.join(self.legacy, name), "w").close()
        for p in (mock.patch.object(selfprotect, "CGROUP", self.arx),
                  mock.patch.object(selfprotect, "LEGACY_CGROUP", self.legacy)):
            p.start()
            self.addCleanup(p.stop)

    def unit(self, base, unit):
        d = os.path.join(base, unit)
        os.makedirs(d, exist_ok=True)
        for name in bpflsm.CG_FILES:
            open(os.path.join(d, name), "w").close()
        return d

    def ino(self, *parts):
        return os.stat(os.path.join(*parts)).st_ino


class TheUnitsAndTheirSlice(unittest.TestCase):
    def test_the_slice_has_no_limits_and_refuses_a_manual_stop(self):
        text = service.slice_text()
        self.assertIn("RefuseManualStop=yes", text)
        self.assertIn("MemoryMin=96M", text)
        for prop in ("MemoryMax=", "MemoryHigh=", "TasksMax=", "CPUQuota=", "MemorySwapMax="):
            self.assertNotIn("\n" + prop, text)

    def test_the_relay_goes_in_it_too(self):
        import inspect
        self.assertIn('f"--slice={ARX_SLICE}"', inspect.getsource(selfprotect))
        self.assertEqual(selfprotect.ARX_SLICE, "arx.slice")


class WhatTheKernelGuards(_Tree):
    def test_the_slices_limits_like_its_units(self):
        self.unit(self.arx, GATE)
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: None):
            got = selfprotect._arx_cgfiles(self.arx)
        for name in bpflsm.CG_ATTR_FILES:
            self.assertEqual(got.get(self.ino(self.arx, name)), bpflsm.ROLE_LIMITS, name)
            self.assertEqual(got.get(self.ino(self.arx, GATE, name)), bpflsm.ROLE_LIMITS, name)
        for name in bpflsm.CG_ACTION_FILES:
            self.assertEqual(got.get(self.ino(self.arx, name)), bpflsm.ROLE_GUARD, name)
        for name in bpflsm.CG_ATTR_FILES + bpflsm.CG_ACTION_FILES:     # system.slice ya no es de Arx
            self.assertNotIn(self.ino(self.legacy, name), got, name)

    def test_a_unit_still_in_system_slice_is_guarded_where_it_is(self):
        self.unit(self.arx, GATE)
        self.unit(self.legacy, "arx-dnsearly.service")
        here = "/" + os.path.relpath(os.path.join(self.legacy, "arx-dnsearly.service"), "/sys/fs/cgroup")
        with mock.patch.object(selfprotect, "systemd_unit_cgroup",
                               lambda unit: here if unit == "arx-dnsearly.service" else None), \
                mock.patch.object(selfprotect, "_unit_cgroup",
                                  lambda unit, root=None: "/" + os.path.relpath(os.path.join(root or self.arx, unit),
                                                                                "/sys/fs/cgroup")):
            got = selfprotect._arx_cgfiles(self.arx)
        self.assertEqual(got.get(self.ino(self.legacy, "arx-dnsearly.service", "cgroup.kill")), 3)
        self.assertEqual(got.get(self.ino(self.legacy, "cgroup.kill")), bpflsm.ROLE_GUARD)


class WhereAUnitIs(unittest.TestCase):
    def setUp(self):
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)

    def test_its_own_slice_or_system_slice_only_while_systemd_has_it_there(self):
        new, old = "/arx.slice/" + GATE, "/system.slice/" + GATE
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: new):
            self.assertTrue(selfprotect.in_unit_cgroup(new, GATE))
            self.assertFalse(selfprotect.in_unit_cgroup(old, GATE))      # alguien que se puso en el sitio de antes
            self.assertEqual(selfprotect._unit_root(GATE), selfprotect.CGROUP)
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: old):
            self.assertTrue(selfprotect.in_unit_cgroup(old, GATE))
            self.assertFalse(selfprotect.in_unit_cgroup(new, GATE))      # systemd no la tiene ahí todavía
            self.assertEqual(selfprotect._unit_root(GATE), selfprotect.LEGACY_CGROUP)
        for said in ("", "/x.slice/" + GATE):                            # parada, o en otro sitio
            with self.subTest(said), mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit, said=said: said):
                self.assertFalse(any(selfprotect.in_unit_cgroup(cg, GATE, unsure=u) for u in (False, True)
                                     for cg in (new, old, "/x.slice/" + GATE)))
        self.assertFalse(selfprotect.in_unit_cgroup("/system.slice/otro.service", GATE))
        self.assertFalse(selfprotect.in_unit_cgroup(None, GATE))


class WhatSystemdSays(unittest.TestCase):
    """De dónde sale: cuándo se le pregunta, cuánto vale lo que dijo y qué pasa si no contesta."""
    CG = "/arx.slice/" + GATE

    def setUp(self):
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)
        self.shown = {GATE: {"ActiveState": "active", "ControlGroup": self.CG}}
        self.asked, self.now, self.ids = [], 1000.0, {self.CG: 7}
        for obj, name, new in ((selfprotect, "_systemd_show", lambda unit, props: self.asked.append(unit) or self.shown.get(unit, {})),
                               (selfprotect.time, "monotonic", lambda: self.now), (selfprotect, "_cgroup_id", lambda cg: self.ids.get(cg))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_a_unit_that_is_not_running_has_none(self):
        for state, is_it in (("activating", True), ("active", True), ("reloading", True), ("deactivating", True), ("inactive", False),
                             ("failed", False)):
            self.shown[GATE]["ActiveState"] = state
            selfprotect.forget_identity()
            self.assertEqual(selfprotect.in_unit_cgroup(self.CG, GATE), is_it, state)
        for state, said in (("active", ""), ("activating", None)):       # arrancando y aún sin cgroup: no se sabe
            self.shown[GATE] = {"ActiveState": state, "ControlGroup": ""}
            self.assertEqual(selfprotect.systemd_unit_cgroup(GATE), said, state)
        self.assertEqual(selfprotect._unit_silent[0], float("-inf"))       # contestó

    def test_any_other_cgroup_is_answered_without_asking(self):
        for cg in ("/arx.slice/otra.service", "/web.slice/" + GATE, self.CG + "/sub", "", None):
            self.assertFalse(selfprotect.in_unit_cgroup(cg, GATE, unsure=True), cg)
        self.assertEqual(self.asked, [])

    def test_what_it_said_holds_for_a_moment_and_for_that_directory(self):
        for _ in range(3):
            self.assertTrue(selfprotect.in_unit_cgroup(self.CG, GATE))
        self.assertEqual(len(self.asked), 1)
        self.shown[GATE] = {"ActiveState": "inactive", "ControlGroup": ""}
        self.ids[self.CG] = 8                            # el mismo nombre, otro directorio
        self.assertFalse(selfprotect.in_unit_cgroup(self.CG, GATE))
        self.shown[GATE] = {"ActiveState": "active", "ControlGroup": self.CG}
        self.ids[self.CG] = 9                            # y al volver a arrancar, otro
        self.assertTrue(selfprotect.in_unit_cgroup(self.CG, GATE))
        self.assertEqual(len(self.asked), 3)
        self.shown[GATE] = {"ActiveState": "inactive", "ControlGroup": ""}
        self.now += selfprotect.UNIT_AT_S
        self.assertFalse(selfprotect.in_unit_cgroup(self.CG, GATE))

    def test_the_verified_one_does_not_count_where_systemd_says_it_is_not(self):
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 90)), mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: self.CG):
            selfprotect._main_cache[GATE] = (40, 90, 0.0)
            self.shown[GATE] = {"ActiveState": "active", "ControlGroup": "/system.slice/" + GATE}
            self.assertFalse(selfprotect.in_unit_cgroup(self.CG, GATE))

    def test_without_the_id_of_the_directory_it_is_asked_each_time(self):
        self.ids.clear()
        self.assertTrue(selfprotect.in_unit_cgroup(self.CG, GATE) and selfprotect.in_unit_cgroup(self.CG, GATE))
        self.assertEqual(len(self.asked), 2)

    def test_the_id_is_the_directory_s(self):
        from arx import cgroupfs
        mock.patch.stopall()
        for sub in ("", "/unified"):                    # en un híbrido, la raíz es la de unified/
            root = os.path.realpath(tempfile.mkdtemp(prefix="cg"))
            self.addCleanup(shutil.rmtree, root, True)
            os.makedirs(f"{root}{sub}/arx.slice/a")
            with mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
                r = cgroupfs.Root(root + sub, magic=None)
                self.addCleanup(r.close)
                with mock.patch.object(selfprotect, "CGROUP_ROOT", root), \
                        mock.patch.object(selfprotect, "_cg_root", lambda r=r: r):
                    self.assertEqual([selfprotect._cgroup_id(f"/arx.slice/{n}") for n in "ab"],
                                     [os.stat(f"{root}{sub}/arx.slice/a").st_ino, None], sub)

    def test_without_an_answer_what_was_known_stays_and_what_is_new_is_not_taken(self):
        self.shown.clear()
        self.assertFalse(selfprotect.in_unit_cgroup(self.CG, GATE))
        self.assertTrue(selfprotect.in_unit_cgroup(self.CG, GATE, unsure=True))
        self.assertFalse(selfprotect.in_unit_cgroup("/system.slice/" + GATE, GATE, unsure=True))
        with mock.patch.object(selfprotect, "_stat", lambda pid: {40: (1, 90), 41: (1, 95)}.get(pid)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: {40: self.CG, 41: "/system.slice/" + GATE}.get(pid)):
            selfprotect._main_cache[GATE] = (40, 90, 0.0)
            self.assertTrue(selfprotect.in_unit_cgroup(self.CG, GATE))
            self.assertFalse(selfprotect.in_unit_cgroup("/system.slice/" + GATE, GATE))
            selfprotect._main_cache[GATE] = (40, 89, 0.0)                     # ese número era de otro
            self.assertFalse(selfprotect.in_unit_cgroup(self.CG, GATE))
            selfprotect._main_cache.clear()
            selfprotect._ident_known.update({(41, 95): (GATE, None), (40, 90): ("arx.service", None)})
            self.assertTrue(selfprotect.in_unit_cgroup("/system.slice/" + GATE, GATE))
            self.assertFalse(selfprotect.in_unit_cgroup(self.CG, GATE))       # el de otra unidad

    def test_if_it_does_not_answer_it_is_not_asked_again_at_once(self):
        self.shown.clear()
        for unit in (GATE, "arx.service", GATE):
            self.assertIsNone(selfprotect.systemd_unit_cgroup(unit))
        self.assertEqual(self.asked, [GATE])
        self.shown[GATE] = {"ActiveState": "active", "ControlGroup": self.CG}
        self.now += selfprotect.UNIT_SILENT_S
        self.assertTrue(selfprotect.in_unit_cgroup(self.CG, GATE))

    def test_the_gate_reads_it_from_its_cache_which_may_be_from_before_the_start(self):
        with mock.patch.dict(selfprotect._unit_cache, on=True):
            for said, own, legacy in (({"ActiveState": "inactive", "ControlGroup": ""}, False, False), ({}, True, False),
                                      ({"ActiveState": "activating", "ControlGroup": ""}, True, False),
                                      ({"ActiveState": "active", "ControlGroup": "/system.slice/" + GATE}, False, True)):
                self.shown[GATE] = said
                with self.subTest(said):
                    self.assertFalse(selfprotect.in_unit_cgroup(self.CG, GATE))
                    self.assertEqual(selfprotect.in_unit_cgroup(self.CG, GATE, unsure=True), own)
                    self.assertEqual(selfprotect.in_unit_cgroup("/system.slice/" + GATE, GATE, unsure=True), legacy)
            self.assertEqual(len(self.asked), 12)        # leerla no cuesta: ni se guarda, ni se espera
            self.shown[GATE] = {"ActiveState": "inactive", "ControlGroup": ""}
            with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 90)), \
                    mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: self.CG):
                selfprotect._main_cache[GATE] = (40, 90, 0.0)      # uno ya comprobado lo sigue siendo
                self.assertTrue(selfprotect.in_unit_cgroup(self.CG, GATE))

    def test_this_process(self):
        self.shown.clear()
        for cg, is_it in ((self.CG, True), ("/user.slice/x", False), (None, False)):
            with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid, cg=cg: cg if pid == os.getpid() else None):
                self.assertEqual(selfprotect.in_own_unit(GATE), is_it)


class TheSlicesDropIns(unittest.TestCase):
    def test_they_are_looked_at_and_removed_like_the_units(self):
        d = tempfile.mkdtemp(prefix="sd")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "arx.slice.d", "50-MemoryMax.conf")
        os.makedirs(os.path.dirname(path))
        with open(path, "w") as f:
            f.write("[Slice]\nMemoryMax=8M\n")
        swept = []
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "_identity_units", lambda: (GATE,)), \
                mock.patch.object(selfprotect, "_dropin_dirs",
                                  lambda unit: [os.path.join(d, f"{unit}.d")]), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit, acc=None, **kw: swept.append(unit) or ([], [])), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **k: []), \
                mock.patch.object(selfprotect, "_keep_unit_files", lambda: ([], [])), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(gate, "keep_own_limits", lambda *a, **k: []):
            out = selfprotect.keep_units({"protect": {"enabled": True}}, {"ok": True})
        self.assertIn("arx.slice", swept)
        self.assertFalse(os.path.exists(path))
        self.assertEqual([f["fp_key"].split("|")[1] for f in out], ["unit_dropins"])
        self.assertIn("/etc/systemd/system.control/arx.slice.d", selfprotect._dropin_dirs("arx.slice"))


if __name__ == "__main__":
    unittest.main()

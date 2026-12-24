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
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: None):      # systemd no lo dice
            self.assertEqual([selfprotect.in_unit_cgroup(cg, GATE) for cg in (new, old)], [True, False])
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: "/x.slice/" + GATE):
            self.assertFalse(any(selfprotect.in_unit_cgroup(cg, GATE) for cg in (new, old, "/x.slice/" + GATE)))
        self.assertFalse(selfprotect.in_unit_cgroup("/system.slice/otro.service", GATE))
        self.assertFalse(selfprotect.in_unit_cgroup(None, GATE))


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
                mock.patch.object(selfprotect, "unit_foreign", lambda unit, acc=None: swept.append(unit) or ([], [])), \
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

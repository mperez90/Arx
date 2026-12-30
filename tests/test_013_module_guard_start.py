"""El arranque del guardián de módulos en un núcleo que no lo admite (un contenedor sin privilegios, por ejemplo): lo que
falta se dice en el estado del escudo del núcleo, y «arrancó sin guardar» solo cuando el guardián arrancó.

Corre con:  python -m unittest discover -s tests
"""
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, kcover, modguard, selfprotect  # noqa: E402

DENIED = PermissionError(1, "Operation not permitted")


def setUpModule():
    lang = mock.patch.dict(os.environ, {"ARX_LANG": "en"})
    lang.start()
    unittest.addModuleCleanup(lang.stop)


def _guard(refused: tuple):
    """ModGuard de mentira: falla el provisional («boot»), el definitivo («real») o los dos."""
    class Guard:
        homes = None

        def __init__(self, maps=None, provisional=None, homes=None):
            self.ids, self.closed = set(), False
            if ("boot" if provisional is not None else "real") in refused:
                raise DENIED

        def protect(self, procs):
            pass

        def protect_ids(self, fds, extra=None, shared=()):
            pass

        def hold_attempts(self):
            return []

        def own_fds(self):
            return []

        def close(self):
            self.closed = True
    return Guard


class TheModuleGuardStarts(unittest.TestCase):
    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events = threading.Lock(), []
        k.mg = k.sg = k.bt = k.kc = k.extra_fds = None
        k._session_maps = lambda: "MAPS"
        k._sync_lineage = lambda: None
        k._mine = lambda ids: {(7, 70)}
        return k

    def start(self, *refused):
        k = self.keeper()
        with mock.patch.object(modguard, "ModGuard", _guard(refused)), \
                mock.patch.object(selfprotect, "_publish_ids", lambda *a: None):
            try:
                k._new_modguard(set())
            except OSError as e:
                return k, e
        return k, None

    def test_started_without_the_provisional_one_it_is_said(self):
        k, err = self.start("boot")
        self.assertIsNone(err)
        self.assertIsNotNone(k.mg)
        self.assertEqual([(e["action"], e["why"]) for e in k.events],
                         [("self_modguard_provisional", "[Errno 1] Operation not permitted")])
        (f,) = selfprotect.findings(k.events)
        self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "high"))

    def test_when_neither_starts_the_caller_gets_the_error_and_nothing_else_is_said(self):
        k, err = self.start("boot", "real")
        self.assertIs(err, DENIED)
        self.assertEqual((k.mg, k.events), (None, []))

    def test_a_normal_start_says_nothing(self):
        k, err = self.start()
        self.assertEqual((err, k.events), (None, []))
        self.assertIsNotNone(k.mg)


class AMissingModuleGuardIsPartOfTheShield(unittest.TestCase):
    def setUp(self):
        self.enterPatch(mock.patch.dict(kcover._state, clear=True))

    def enterPatch(self, p):
        p.start()
        self.addCleanup(p.stop)

    def health(self, st):
        kcover._state.pop("shield_at", None)
        with mock.patch.object(selfprotect, "ask_gate", return_value=st), \
                mock.patch.object(selfprotect, "gate_status", lambda *a, **k: st):
            return kcover.shield_health(1e9)

    def test_it_is_listed_with_its_reason_once(self):
        st = {"kcover": ["setuid"], "kcover_missing": {}, "lineage": ["fork"], "modguard": False,
              "modguard_failed": True, "modguard_why": "PermissionError: refused"}
        (f,) = self.health(st)
        self.assertEqual((f["kind"], f["sev"]), ("kernel_shield_degraded", "med"))
        self.assertEqual(f["target"]["missing"], {"module_guard": "PermissionError: refused"})
        self.assertIn("module_guard", f["detail"])
        self.assertEqual(self.health(st), [])

    def test_with_the_rest_of_the_shield_off_it_is_still_listed(self):
        (f,) = self.health({"kcover": None, "kcover_failed": False, "modguard_failed": True, "modguard_why": "x"})
        self.assertEqual(f["target"]["missing"].get("module_guard"), "x")

    def test_off_in_the_configuration_it_is_not_missing(self):
        self.assertEqual(self.health({"kcover": None, "kcover_failed": False, "modguard": False,
                                      "modguard_failed": False, "modguard_why": "off"}), [])


class TheKeeperKnowsWhetherItFailed(unittest.TestCase):
    """Keeper._sync_modules: falta por un fallo, no por estar apagado o no admitirlo este núcleo."""

    def sync(self, *, mode="enforce", available=(True, None), new=None):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.cfg = threading.Lock(), [], {}
        k.mg, k.mg_mode, k.mod_unlocked_until, k.mg_failed = None, None, 0, None
        k.retry = {"modguard": mock.Mock(ready=lambda: True)}
        k._new_modguard = mock.Mock(side_effect=new)
        with mock.patch.object(modguard, "settings", lambda cfg: {"guard": mode}), \
                mock.patch.object(bpflsm, "available", lambda: available), \
                mock.patch("builtins.print"):
            k._sync_modules(set())
        return k

    def test_a_refused_load_is_a_failure(self):
        k = self.sync(new=DENIED)
        self.assertTrue(k.mg_failed)
        self.assertIn("Operation not permitted", k.mg_why)

    def test_a_kernel_without_the_lsm_is_not(self):
        self.assertFalse(self.sync(available=(False, "no bpf")).mg_failed)

    def test_nor_is_being_off(self):
        self.assertFalse(self.sync(mode="off").mg_failed)


if __name__ == "__main__":
    unittest.main()

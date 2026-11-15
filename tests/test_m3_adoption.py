"""Pista Q · M3 parte 3 — adopción durante la maduración: SOLO lo verificado (la parte delicada).

Un servicio/ejecutable NUEVO de procedencia VERIFICADA y arrancado por systemd se adopta en silencio mientras la
base madura (≤7 días tras sellar). Todo lo demás alerta. Spec: §3. arx-98 revisa adversarialmente.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys
import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, guard  # noqa: E402

NOW = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)


def _sealed_base(days_ago=1, immature=False, mature_log=True):
    sealed_at = (NOW - timedelta(days=days_ago)).isoformat(timespec="seconds")
    # 30 muestras ASCENDENTES en las 30 h previas al sellado (cubren las 4 franjas, >24 h, estables)
    log = [{"at": (NOW - timedelta(days=days_ago) - timedelta(hours=29 - h)).isoformat(), "new": 0}
           for h in range(30)]
    return {"meta": {"sealed": True, "sealed_at": sealed_at, "sealed_immature": immature,
                     "sample_log": log if mature_log else []},
            "sets": {"services": {}, "executables": {}}}


def _verified(_path):
    return {"verified": True, "package": "packagekit", "reason": "ok"}


def _unverified(_path):
    return {"verified": False, "reason": "it does not belong to any package"}


class AdoptsOnlyTheVerified(unittest.TestCase):

    def _decide(self, finding, base=None, verify=_verified, started=lambda e: True, now=NOW):
        return guard.maturation_adopt(finding, base or _sealed_base(), verify=verify, started=started, now=now)

    # ── lo que SÍ se adopta ──
    def test_verified_executable_started_by_systemd_is_adopted(self):
        f = {"kind": "executables", "set": "executables", "item": "/usr/lib/packagekit/packagekitd"}
        self.assertTrue(self._decide(f))

    def test_verified_service_is_adopted(self):
        f = {"kind": "services", "set": "services", "item": "polkit.service"}
        # servicio: se resuelve su MainPID→exe; aquí inyectamos verify, y _service_main_exe devuelve algo real-ish
        with unittest.mock.patch.object(guard, "_service_main_exe", lambda u: "/usr/lib/polkit-1/polkitd"):
            self.assertTrue(guard.maturation_adopt(f, _sealed_base(), verify=_verified, now=NOW))

    # ── lo que NO se adopta (alerta) ──
    def test_unverified_is_not_adopted(self):
        f = {"kind": "executables", "set": "executables", "item": "/usr/bin/weird"}
        self.assertFalse(self._decide(f, verify=_unverified))

    def test_an_executable_from_a_login_session_is_not_adopted(self):
        f = {"kind": "executables", "set": "executables", "item": "/usr/bin/python3"}
        self.assertFalse(self._decide(f, started=lambda e: False))  # no corre bajo un .service de sistema

    def test_a_temp_path_binary_is_not_adopted(self):
        for p in ("/tmp/x", "/dev/shm/y", "/var/tmp/z", "/run/user/1000/a"):
            f = {"kind": "executables", "set": "executables", "item": p}
            self.assertFalse(self._decide(f), p)

    def test_a_relative_or_nonpath_item_is_not_adopted(self):
        self.assertFalse(self._decide({"kind": "executables", "set": "executables", "item": "bash"}))
        self.assertFalse(self._decide({"kind": "executables", "set": "executables", "item": None}))

    def test_integrity_and_login_are_never_adopted(self):
        for kind in ("integrity", "login_users", "listen_ports", "unexpected_exec"):
            self.assertFalse(self._decide({"kind": kind, "set": kind, "item": "/usr/bin/x"}))

    def test_outside_the_maturation_period_nothing_is_adopted(self):
        old = _sealed_base(days_ago=8)  # 8 días > 7
        f = {"kind": "executables", "set": "executables", "item": "/usr/lib/packagekit/packagekitd"}
        self.assertFalse(self._decide(f, base=old))

    def test_an_unsealed_base_is_not_in_maturation(self):
        self.assertFalse(baseline.in_maturation({"meta": {"sealed": False}}, now=NOW))


class MaturationPeriod(unittest.TestCase):

    def test_seven_day_window_from_sealing(self):
        self.assertTrue(baseline.in_maturation(_sealed_base(days_ago=6), now=NOW))
        self.assertFalse(baseline.in_maturation(_sealed_base(days_ago=8), now=NOW))

    def test_sealed_immature_stays_until_mature(self):
        imm = _sealed_base(days_ago=2, immature=True, mature_log=False)  # inmadura, sin log maduro
        self.assertTrue(baseline.in_maturation(imm, now=NOW))
        # una vez madura (log maduro), ya no cuenta como periodo por inmadurez
        imm_mature = _sealed_base(days_ago=2, immature=True, mature_log=True)
        self.assertFalse(baseline.in_maturation(imm_mature, now=NOW))


class SweepStepAdoptsAndRecords(unittest.TestCase):
    """El paso del barrido: lo verificado se adopta (no sale como hallazgo), lo demás pasa."""

    def setUp(self):
        import tempfile
        d = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        import importlib
        from arx import config
        importlib.reload(config)

    def test_the_verified_one_is_dropped_the_rest_kept(self):
        base = _sealed_base()
        good = {"kind": "executables", "set": "executables", "item": "/usr/lib/pk/d", "sev": "low"}
        bad = {"kind": "executables", "set": "executables", "item": "/usr/bin/evil", "sev": "high"}
        session = {"kind": "login_users", "set": "login_users", "item": "root@1.2.3.4", "sev": "high"}
        with unittest.mock.patch.object(guard, "maturation_adopt", side_effect=lambda f, b, **k: f is good), \
             unittest.mock.patch.object(guard.baseline, "accept", return_value=True):
            kept = guard._maturation_step([good, bad, session], base)
        self.assertNotIn(good, kept)
        self.assertIn(bad, kept)
        self.assertIn(session, kept)


if __name__ == "__main__":
    import unittest.mock  # noqa: F401
    unittest.main()

"""0.1.3: lo que Arx dice del chip TPM de este servidor (tpmchip) y cuándo lo pregunta."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from arx import tpmek, tpmseal  # noqa: E402
from arx.modules import doctor, selfprotect, service, tpmchip, tpmlock  # noqa: E402


class Chip(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="chip")
        self.addCleanup(tmp.cleanup)
        self.got, self.asked, self.boot, self.examine = {"state": "bare"}, [], "b1", tpmek.examine

        def examine(get=None, pool=None, at=None):
            self.asked.append((get is not None, pool))
            return dict(self.got)
        for p in (mock.patch.dict(os.environ, ARX_STATE_DIR=tmp.name, ARX_CONFIG_DIR=tmp.name),
                  mock.patch.object(tpmek, "examine", examine), mock.patch.object(selfprotect, "_boot_id", lambda: self.boot),
                  mock.patch.dict(tpmchip._look, at=None)):
            p.start()
            self.addCleanup(p.stop)

    def test_once_per_boot_and_not_in_the_first_minutes(self):
        with mock.patch.object(tpmchip.time, "monotonic") as clock:
            clock.return_value = 10.0
            self.assertFalse(tpmchip.due())
            clock.return_value += tpmchip.SETTLE_S
            self.assertTrue(tpmchip.due())
            self.got = {"state": "busy"}
            tpmchip.update_safely()
            self.assertFalse(tpmchip.due())
            clock.return_value += tpmchip.RETRY_S                   # ocupado: más tarde, otra vez
            self.assertTrue(tpmchip.due())
            self.got = {"state": "bare"}
            tpmchip.update_safely()
            clock.return_value += tpmchip.RETRY_S
            self.assertFalse(tpmchip.due())
            self.boot = "b2"
            clock.return_value += tpmchip.RETRY_S
            self.assertTrue(tpmchip.due())
        self.assertEqual(self.asked, [(False, []), (False, [])])    # el guardián no baja nada

    def test_only_a_chip_without_its_key_is_a_finding(self):
        for state in tpmchip.STATES:
            self.got = {"state": state, "srk": "00"}
            tpmchip.update()
            self.assertEqual([f["sev"] for f in tpmchip.findings()], ["med"] if state == "foreign" else [], state)

    def test_doctor_says_every_state_and_warns_only_of_two(self):
        said = set()
        for state in tpmchip.STATES:
            self.boot, self.got = state, {"state": state, "maker": "Infineon", "why": "x"}
            tpmchip.update()
            got = doctor.check_tpm_chip({})
            said.add(got["detail"])
            self.assertEqual(got["status"] == doctor.WARN, state in ("program", "foreign"), state)
        self.assertEqual(len(said), len(tpmchip.STATES))

    def test_a_tpm_that_only_the_gate_opens_is_not_a_missing_one(self):
        from arx.modules import doctor as d
        reply = {"tpm_half": {"state": "ok"}}
        with mock.patch.object(tpmseal, "available", lambda: False), \
                mock.patch.dict(tpmseal._state, why="denied"), mock.patch.object(service, "_systemd_available", lambda: False), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: reply):
            with mock.patch.dict(tpmseal._state, refused=True):
                self.assertEqual(self.examine()["state"], "busy")
                self.assertEqual(d.check_tpm_half({})["status"], d.OK)
                self.assertNotIn("sin TPM", d.check_tpm_half({})["detail"])
                for reply, why in (({"tpm_half": {"state": "error", "why": "rc 0x101"}}, "0x101"), (None, "denied")):
                    got = d.check_tpm_half({})
                    self.assertEqual(got["status"], d.WARN)
                    self.assertIn(why, got["detail"])
            with mock.patch.dict(tpmseal._state, refused=False):       # sin TPM, o uno 1.2
                self.assertEqual(self.examine()["state"], "none")
                self.assertIn("sin TPM", d.check_tpm_half({})["detail"])

    def test_with_the_gate_in_charge_the_doctor_does_not_open_it(self):
        opened, said = [], {}
        self.boot = "b9"
        for p in (mock.patch.object(tpmseal, "available", lambda: opened.append("available") or True),
                  mock.patch.object(tpmseal, "refused", lambda: False),
                  mock.patch.object(tpmseal, "half_lock_state", lambda: opened.append("half") or "ok"),
                  mock.patch.object(tpmlock, "doctor_line", lambda: opened.append("line")),
                  mock.patch.object(doctor, "_half_unit", lambda: None),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"loaded": True, "tpm_half": said})):
            p.start()
            self.addCleanup(p.stop)
        for state, status in (("ok", doctor.OK), ("created", doctor.OK), ("unused", doctor.OK), ("none", doctor.OK),
                              ("gone", doctor.FAIL), ("replaced", doctor.WARN), ("error", doctor.WARN)):
            said["state"] = state
            self.assertEqual(doctor.check_tpm_half({})["status"], status, state)
        said["why"] = str(tpmseal.TPMError(tpmseal.RC_NV_SPACE))
        self.assertIn("no queda sitio", doctor.check_tpm_half({})["detail"])
        self.assertEqual(doctor.check_tpm_chip({})["status"], doctor.OK)       # el guardián aún no miró
        self.assertEqual((opened, self.asked), ([], []))

    def test_the_doctor_follows_a_kept_certificate_without_the_chip(self):
        self.got = {"state": "unknown", "maker": "m", "srk": "0a", "cert": b"leaf", "chain": [b"mid"]}
        tpmchip.update()
        self.asked.clear()
        followed = []

        def follow(cert, chain, get=None, pool=None, at=None):
            followed.append((cert, chain, get is not None))
            return {"state": "vouched", "maker": "m", "new": [b"der"]}
        with mock.patch.object(tpmek, "follow", follow), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"loaded": True, "tpm_half": {"state": "ok"}}):
            self.assertIn("m", doctor.check_tpm_chip({})["detail"])
            doctor.check_tpm_chip({})
        self.assertEqual((followed, self.asked), ([(b"leaf", [b"mid"], True)], []))
        self.assertEqual((tpmchip.last()["state"], tpmchip.last()["srk"]), ("vouched", "0a"))

    def test_the_missing_issuer_is_asked_for_once_a_day_and_kept(self):
        self.got = {"state": "unknown", "maker": "m"}
        doctor.check_tpm_chip({})
        doctor.check_tpm_chip({})
        self.assertEqual([a[0] for a in self.asked], [True, False])
        with mock.patch.object(tpmchip.time, "time", lambda: 4e9):
            self.got = {"state": "vouched", "maker": "m", "new": [b"der"]}
            doctor.check_tpm_chip({})
        self.boot, self.got = "b2", {"state": "vouched", "maker": "m"}
        doctor.check_tpm_chip({})
        doctor.check_tpm_chip({})
        self.assertEqual(self.asked[2:], [(True, []), (True, [b"der"])])


class ByProgram(unittest.TestCase):
    def test_where_the_kernel_hangs_it(self):
        with tempfile.TemporaryDirectory() as d:
            for name, where in (("tpm0", "/sys/devices/platform/MSFT0101:00/tpm/tpm0"), ("tpm1", "/sys/devices/virtual/tpm/tpm1")):
                os.symlink(where, f"{d}/{name}")
            with mock.patch.object(tpmseal, "SYS_TPM", d), mock.patch.object(tpmseal, "TEST_DEVICE", None):
                for dev, want in (("/dev/tpmrm0", False), ("/dev/tpm0", False), ("/dev/tpmrm1", True), (None, False)):
                    with mock.patch.object(tpmseal, "_device", lambda dev=dev: dev):
                        self.assertEqual(tpmseal.by_program(), want, dev)


if __name__ == "__main__":
    unittest.main()

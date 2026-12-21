"""0.1.2 · el estado del gate que falta, con TPM: con su llave sellada o con rastros suyos, «forged»; sin ellos pero con
el contador de Arx pasado de cero, «previous» (hubo antes una instalación de Arx: crítico, y del disco solo lo que no
afloja); nunca usado, una primera vez. Si el TPM no contesta, se vuelve a mirar el contador.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, tpmseal  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402

RC_RETRY = 0x922


class FakeTPM:
    """Lo justo de un TPM 2.0 para el contador de Arx: NV_ReadPublic, NV_DefineSpace, NV_Increment y NV_Read, sobre los
    bytes que manda NVCounter. Con `down`, no contesta (TPM_RC_RETRY)."""

    def __init__(self):
        self.nv: dict[int, dict] = {}
        self.down = False

    def xfer(self, cmd: bytes):
        _tag, size, cc = struct.unpack(">HII", cmd[:10])
        assert size == len(cmd)
        if self.down:
            return RC_RETRY, b""
        body = cmd[10:]
        if cc == tpmseal.CC_NV_READPUBLIC:
            idx = struct.unpack(">I", body[:4])[0]
            if idx not in self.nv:
                return 0x18B, b""
            return 0, b"\0" * 16
        if cc == tpmseal.CC_NV_DEFINE:
            assert struct.unpack(">I", body[:4])[0] == tpmseal.TPM_RH_OWNER
            p = 8 + struct.unpack(">I", body[4:8])[0]
            p += 2 + struct.unpack(">H", body[p:p + 2])[0]
            idx = struct.unpack(">I", body[p + 2:p + 6])[0]
            if idx in self.nv:
                return 0x14C, b""
            self.nv[idx] = {"value": None}
            return 0, b""
        idx = struct.unpack(">I", body[4:8])[0]
        if idx not in self.nv:
            return 0x18B, b""
        slot = self.nv[idx]
        if cc == tpmseal.CC_NV_INCREMENT:
            slot["value"] = (slot["value"] or 0) + 1
            return 0, b""
        if cc == tpmseal.CC_NV_READ:
            if slot["value"] is None:
                return tpmseal.RC_NV_UNINITIALIZED, b""
            return 0, struct.pack(">I", 10) + struct.pack(">H", 8) + struct.pack(">Q", slot["value"]) + b"\0" * 5
        return 0x143, b""


class _WithTPM(unittest.TestCase):
    """Un TPM falso para el contador; la llave del estado, en claro (sellarla con el TPM de verdad lo prueba el lab con
    swtpm)."""

    def setUp(self):
        super().setUp()
        self.tpm = tpm = FakeTPM()

        class Counter(tpmseal.NVCounter):
            def _xfer(self, cmd):
                return tpm.xfer(cmd)
        self.counter = Counter(device="/dev/fake-tpm")
        self.key_kind = "plain"
        for p in (mock.patch.object(tpmseal, "available", lambda: True),
                  mock.patch.object(tpmseal, "NVCounter", Counter),
                  mock.patch.object(tpmseal, "_state_key",
                                    lambda name, create: (None, self.key_kind) if self.key_kind != "tpm2"
                                    else (b"k" * 32, "tpm2")),
                  mock.patch.dict(tpmseal._nv, {"counter": None, "why": None, "at": 0.0})):
            p.start()
            self.addCleanup(p.stop)

    def sealed(self, times=3):
        self.counter.ensure()
        for _ in range(times - 1):
            self.counter.increment()


class TheTPMSaysWhetherArxWasHereBefore(_WithTPM):
    def test_its_key_still_sealed_without_the_state_is_forged(self):
        self.sealed()
        for kind in ("tpm2", "lost"):
            with self.subTest(kind=kind):
                self.key_kind = kind
                self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_counter_past_zero_without_the_key_is_an_earlier_installation(self):
        self.sealed()
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "previous")

    def test_never_used_is_a_first_time(self):
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_a_counter_defined_but_never_raised_is_a_first_time(self):
        self.counter.define()
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_a_tpm_that_does_not_answer_now_is_not_a_first_time(self):
        self.sealed()
        self.tpm.down = True
        self.assertIsNone(tpmseal._nv_seen())
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "unavailable")
        with mock.patch.object(tpmseal.NVCounter, "_xfer", mock.Mock(side_effect=OSError("busy"))):
            self.assertIsNone(tpmseal._nv_seen())

    def test_with_the_owner_password_set_nothing_is_defined_and_nothing_is_forged(self):
        real = self.tpm.xfer

        def owner_locked(cmd):
            if struct.unpack(">I", cmd[6:10])[0] == tpmseal.CC_NV_DEFINE:
                return 0x9A2, b""                                            # TPM_RC_BAD_AUTH
            return real(cmd)
        self.counter._xfer = owner_locked
        with self.assertRaises(tpmseal.TPMError):
            self.counter.ensure()
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_without_a_tpm_it_is_for_the_disk_to_say(self):
        with mock.patch.object(tpmseal, "available", lambda: False):
            self.sealed()
            self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")


class TheGateKnowsWhenItStopsToBeRemoved(_Gate):
    """_purging: la parada para quitar Arx o bajarlo de versión (la transacción del paquete y, con cuentas, el permiso
    usado y vivo)."""

    def _stopping(self, permit=None, accounts_=True, transaction=False, what="remove"):
        self.start()
        if not accounts_:
            self.k.accts = {"accounts": {}, "secrets": {}, "doc": {}}
        if permit is not None:
            self.k.permits[what] = permit
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": transaction):
            return self.k._purging()

    def _permit(self, what="remove", used=True, live=True):
        return {"what": what, "to": "0.1.1.1" if what == "downgrade" else None, "by": "mperez",
                "until": time.time() + (600 if live else -1), "used_at": time.time() if used else None, "gate": True}

    def test_with_the_permit_used_during_the_package_transaction(self):
        self.assertTrue(self._stopping(self._permit(), transaction=True))
        self.assertTrue(self._stopping(self._permit("downgrade"), transaction=True, what="downgrade"))

    def test_a_restart_with_the_permit_used_but_no_package_running_is_not(self):
        self.assertFalse(self._stopping(self._permit("downgrade"), what="downgrade"))

    def test_a_permit_not_used_or_expired_is_not(self):
        self.assertFalse(self._stopping(self._permit(used=False), transaction=True))
        self.assertFalse(self._stopping(self._permit(live=False), transaction=True))

    def test_with_accounts_the_transaction_alone_is_not_enough(self):
        self.assertFalse(self._stopping(transaction=True))
        self.assertFalse(self._stopping(accounts_=False))

    def test_without_accounts_a_package_transaction_of_arx_is_enough(self):
        self.assertTrue(self._stopping(accounts_=False, transaction=True))

    def test_the_permit_check_of_the_package_is_what_uses_it(self):
        self.start()
        self.k.permits["remove"] = self._permit(used=False)
        self.assertTrue(self.ask({"op": "permit_check", "what": "remove"})["permit"])
        self.assertFalse(self.k._purging())                                       # sin el paquete en marcha, no
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.assertTrue(self.k._purging())
        self.assertIn("reseal", json.loads((config.state_dir() / accounts.GATE_STATE).read_text()))


class TheGateWithATPM(_WithTPM, _Gate):
    """El gate de verdad (el del arnés), con el TPM falso: cómo encuentra su estado al volver."""

    def setUp(self):
        super().setUp()
        tpmseal._keys.clear()
        self.addCleanup(tpmseal._keys.clear)
        self.prog = ["a" * 64, "0.1.2"]
        p = mock.patch.object(selfprotect, "_program_id", lambda: list(self.prog))
        p.start()
        self.addCleanup(p.stop)

    def _stop_with(self, what):
        self.start()
        self.k.permits[what] = {"what": what, "to": "0.1.1.1" if what == "downgrade" else None, "by": "mperez",
                                "until": time.time() + 600, "used_at": None, "gate": True}
        self.assertTrue(self.ask({"op": "permit_check", "what": what, "to": "0.1.1.1"})["permit"])
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()                                                        # el paquete lo para

    def _loosen(self):
        p = config.config_path()
        d = json.loads(p.read_text())
        d["protect"] = {"enabled": False}
        p.write_text(json.dumps(d))

    def _restart(self):
        self.k = selfprotect.Keeper(selfprotect.gate_config())
        return self.k

    def _said(self, *actions):
        return [e["action"] for e in self.k.events if e["action"] in actions]

    def test_installed_again_after_it_was_removed_is_an_earlier_installation_critical_and_strict(self):
        self._stop_with("remove")
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self._loosen()
        self._restart()
        self.assertEqual(self.k.auth_seal, "previous")
        self.assertEqual(self._said("self_state_previous", "self_state_gone", "self_state_tampered"),
                         ["self_state_previous"])
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_state_previous"])
        self.assertEqual([(x["sev"], x["kind"]) for x in found], [("crit", "self_tamper")])
        self.assertIn("instalación anterior", found[0]["detail"])
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)        # nada que afloje
        summary = self.k._auth_summary()
        self.assertEqual((summary["state"], summary["missing"]), ("previous", True))

    def test_the_state_deleted_with_its_key_left_behind_is_forged(self):
        self.start()
        self.k.close()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        tpmseal._key_path(selfprotect.GATE_SEAL).write_bytes(b"AK1" + b"\0" * 32)
        self._restart()
        self.assertEqual(self.k.auth_seal, "forged")
        gone = [e for e in self.k.events if e["action"] == "self_state_gone"]
        self.assertEqual([(e["tpm"], e["while_stopped"]) for e in gone], [(True, True)])
        self.assertEqual(self._said("self_state_previous"), [])

    def test_a_first_installation_on_a_tpm_never_used_by_arx_is_quiet(self):
        self._restart()
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual(self._said("self_state_previous", "self_state_gone", "self_state_tampered"), [])
        self.assertEqual(self.counter.read(), 1)                # creado después de escribir su estado

    def test_a_first_start_cut_before_its_counter_is_still_a_first_time_after(self):
        with mock.patch.object(tpmseal, "state_commit", lambda obj: None):
            self._restart()                                      # el estado escrito; el contador, sin crear
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.k.close()
        self._restart()
        self.assertIn(self.k.auth_seal, selfprotect.SEALED_GOOD)
        self.assertEqual(self._said("self_state_previous", "self_state_gone", "self_state_tampered"), [])

    def test_a_tpm_silent_at_the_start_is_looked_at_again(self):
        self.start()
        self.k.close()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self.tpm.down = True
        self._restart()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.assertEqual(self._said("self_state_unchecked"), ["self_state_unchecked"])
        self.assertEqual(self.k.auth["prudent"]["why"], "unavailable")
        self.tpm.down = False
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(self.k.auth_seal, "previous")
        self.assertEqual(self.k.sealed["verdict"], "previous")
        self.assertEqual(self._said("self_state_previous"), ["self_state_previous"])
        self.assertEqual(self.k.auth["prudent"]["why"], "previous")              # lo remoto sigue esperando

    def test_a_tpm_silent_at_the_start_and_never_used_is_a_first_time_once_it_answers(self):
        self.tpm.down = True
        self._restart()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.tpm.down = False
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertNotIn("prudent", self.k.auth)
        self.assertEqual(self._said("self_state_previous", "self_state_tampered"), [])

    def test_back_to_the_same_version_after_a_downgrade_compares_with_what_was_sealed(self):
        self._stop_with("downgrade")
        self._loosen()
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)
        self.assertEqual(self._said("self_reseal_unused"), ["self_reseal_unused"])
        self.assertTrue(selfprotect.settings(selfprotect.gate_config())["enabled"])

    def test_another_version_installed_takes_the_disk(self):
        self._stop_with("downgrade")
        self._loosen()
        self.prog = ["b" * 64, "0.1.2"]
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], False)
        self.assertFalse(selfprotect.settings(self.k.cfg)["enabled"])            # y es lo que aplica (W4)


if __name__ == "__main__":
    unittest.main()

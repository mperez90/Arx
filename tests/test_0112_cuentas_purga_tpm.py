"""0.1.2 · el estado del gate con TPM tras quitar Arx: quitarlo con permiso deja dicho al TPM que lo siguiente es una
instalación nueva (sin aviso al volver a instalar); quitarlo sin permiso, o borrar a mano, sigue siendo «forged».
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


class FakeTPM:
    """Lo justo de un TPM 2.0 para el contador y para un índice ordinario de 8 bytes: NV_ReadPublic, NV_DefineSpace,
    NV_Increment, NV_Write y NV_Read, sobre los bytes que mandan NVCounter y NVMark."""

    def __init__(self):
        self.nv: dict[int, dict] = {}

    def xfer(self, cmd: bytes):
        _tag, size, cc = struct.unpack(">HII", cmd[:10])
        assert size == len(cmd)
        body = cmd[10:]
        if cc == tpmseal.CC_NV_READPUBLIC:
            return (0, b"") if struct.unpack(">I", body[:4])[0] in self.nv else (0x18B, b"")
        if cc == tpmseal.CC_NV_DEFINE:
            assert struct.unpack(">I", body[:4])[0] == tpmseal.TPM_RH_OWNER
            p = 8 + struct.unpack(">I", body[4:8])[0]
            p += 2 + struct.unpack(">H", body[p:p + 2])[0]
            pub_len = struct.unpack(">H", body[p:p + 2])[0]
            idx, alg, attrs, _pol, dsize = struct.unpack(">IHIHH", body[p + 2:p + 2 + pub_len])
            assert (alg, dsize) == (tpmseal.TPM_ALG_SHA256, 8)
            if idx in self.nv:
                return 0x14C, b""
            self.nv[idx] = {"counter": bool(attrs & 0x10), "value": None}
            return 0, b""
        idx = struct.unpack(">I", body[4:8])[0]
        if idx not in self.nv:
            return 0x18B, b""
        slot = self.nv[idx]
        if cc == tpmseal.CC_NV_INCREMENT:
            assert slot["counter"]
            slot["value"] = (slot["value"] or 0) + 1
            return 0, b""
        if cc == tpmseal.CC_NV_WRITE:
            assert not slot["counter"]                                  # a un contador no se le escribe
            p = 8 + 4 + struct.unpack(">I", body[8:12])[0]
            n = struct.unpack(">H", body[p:p + 2])[0]
            assert n == 8 and struct.unpack(">H", body[p + 2 + n:p + 4 + n])[0] == 0
            slot["value"] = struct.unpack(">Q", body[p + 2:p + 2 + n])[0]
            return 0, b""
        if cc == tpmseal.CC_NV_READ:
            if slot["value"] is None:
                return tpmseal.RC_NV_UNINITIALIZED, b""
            return 0, struct.pack(">I", 10) + struct.pack(">H", 8) + struct.pack(">Q", slot["value"]) + b"\0" * 5
        return 0x143, b""


class _WithTPM(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tpm = FakeTPM()

        def counter():
            c = tpmseal.NVCounter(device="/dev/fake-tpm")
            c._xfer = self.tpm.xfer
            return c

        def mark():
            m = tpmseal.NVMark(device="/dev/fake-tpm")
            m._xfer = self.tpm.xfer
            return m
        self.counter = counter()
        for p in (mock.patch.object(tpmseal, "available", lambda: True),
                  mock.patch.object(tpmseal, "_nv_raw", counter), mock.patch.object(tpmseal, "_mark_raw", mark),
                  mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")),
                  mock.patch.dict(tpmseal._nv, {"counter": self.counter, "why": None})):
            p.start()
            self.addCleanup(p.stop)

    def sealed(self, times=3):
        self.counter.ensure()
        for _ in range(times - 1):
            self.counter.increment()


class TheTPMKnowsAboutARemovalWithAPermit(_WithTPM):
    def test_a_machine_that_sealed_and_lost_its_state_is_forged(self):
        self.sealed()
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_after_a_removal_with_a_permit_it_is_a_first_time(self):
        self.sealed()
        self.assertTrue(tpmseal.mark_purged(tpmseal.nv_read()))
        self.assertEqual(tpmseal.purge_mark(), 3)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_once_the_new_gate_seals_the_mark_is_worth_nothing(self):
        self.sealed()
        tpmseal.mark_purged(tpmseal.nv_read())
        self.counter.increment()                                         # el gate nuevo selló (y después lo borran)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_mark_with_another_value_is_worth_nothing(self):
        self.sealed()
        tpmseal.mark_purged(2)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_key_still_sealed_is_forged_whatever_the_mark(self):
        self.sealed()
        tpmseal.mark_purged(tpmseal.nv_read())
        with mock.patch.object(tpmseal, "_state_key", lambda name, create: (b"k" * 32, "tpm2")):
            self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_never_used_is_a_first_time_and_nothing_is_marked_without_a_value(self):
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")
        self.assertFalse(tpmseal.mark_purged(None))
        self.assertFalse(tpmseal.mark_purged(0))
        self.assertEqual(tpmseal.purge_mark(), 0)


class TheGateMarksItOnlyWhenRemovedWithAPermit(_Gate):
    def _stopping(self, permit=None, accounts_=True, transaction=False):
        self.start()
        if not accounts_:
            self.k.accts = {"accounts": {}, "secrets": {}, "doc": {}}
        if permit is not None:
            self.k.permits["remove"] = permit
        self.k._auth_nv = 7
        marked = []
        with mock.patch.object(tpmseal, "state_commit", lambda obj: None), \
                mock.patch.object(tpmseal, "nv_read", lambda: 7), \
                mock.patch.object(tpmseal, "mark_purged", lambda v: marked.append(v) or True), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": transaction):
            self.k.close()
        return marked

    def test_with_the_permit_used_it_marks_the_counter_it_stopped_at(self):
        permit = {"what": "remove", "to": None, "by": "mperez", "until": time.time() + 600, "used_at": time.time(),
                  "gate": True}
        self.assertEqual(self._stopping(permit), [7])

    def test_a_permit_not_used_or_expired_does_not(self):
        base = {"what": "remove", "to": None, "by": "mperez", "gate": True}
        self.assertEqual(self._stopping({**base, "until": time.time() + 600, "used_at": None}), [])
        self.assertEqual(self._stopping({**base, "until": time.time() - 1, "used_at": time.time() - 900}), [])

    def test_without_a_permit_nor_a_package_removal_it_does_not(self):
        self.assertEqual(self._stopping(transaction=True), [])           # con cuentas, la transacción sola no basta
        self.assertEqual(self._stopping(accounts_=False), [])

    def test_without_accounts_a_package_transaction_of_arx_is_enough(self):
        self.assertEqual(self._stopping(accounts_=False, transaction=True), [7])

    def test_the_permit_check_of_the_package_is_what_uses_it(self):
        self.start()
        self.k.permits["remove"] = {"what": "remove", "to": None, "by": "mperez", "until": time.time() + 600,
                                    "used_at": None, "gate": True}
        self.assertTrue(self.ask({"op": "permit_check", "what": "remove"})["permit"])
        self.assertTrue(self.k._purging())
        self.assertIn("reseal", json.loads((config.state_dir() / accounts.GATE_STATE).read_text()))


if __name__ == "__main__":
    unittest.main()

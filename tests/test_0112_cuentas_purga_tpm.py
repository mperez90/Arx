"""0.1.2 · el estado del gate con TPM tras quitar Arx o bajarlo de versión: con el permiso usado, el gate deja en el
TPM una marca atada a su llave, al contador y al arranque. Volver a instalar en ese mismo arranque es una instalación
nueva; en otro, una reinstalación (sin crítico y sin aflojar nada); sin esa marca, o con otra, «forged».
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
    """Lo justo de un TPM 2.0 para el contador y para índices ordinarios: NV_ReadPublic (con la forma pública),
    NV_DefineSpace, NV_UndefineSpace no (lo hace la prueba a mano), NV_Increment, NV_Write, NV_WriteLock, NV_Read y
    ReadClock (el resetCount), sobre los bytes que mandan NVCounter y NVMark."""

    def __init__(self):
        self.nv: dict[int, dict] = {}
        self.reset = 7

    def xfer(self, cmd: bytes):
        _tag, size, cc = struct.unpack(">HII", cmd[:10])
        assert size == len(cmd)
        body = cmd[10:]
        if cc == tpmseal.CC_READ_CLOCK:
            return 0, struct.pack(">QQII", 123, 456, self.reset, 0) + b"\1"
        if cc == tpmseal.CC_NV_READPUBLIC:
            idx = struct.unpack(">I", body[:4])[0]
            if idx not in self.nv:
                return 0x18B, b""
            slot = self.nv[idx]
            attrs = slot["attrs"] | (tpmseal.TPMA_NV_WRITTEN if slot["value"] is not None else 0) | \
                (tpmseal.TPMA_NV_WRITELOCKED if slot["locked"] else 0)
            pub = struct.pack(">IHI", idx, tpmseal.TPM_ALG_SHA256, attrs) + struct.pack(">H", 0) + \
                struct.pack(">H", slot["size"])
            return 0, struct.pack(">H", len(pub)) + pub + struct.pack(">H", 0)
        if cc == tpmseal.CC_NV_DEFINE:
            assert struct.unpack(">I", body[:4])[0] == tpmseal.TPM_RH_OWNER
            p = 8 + struct.unpack(">I", body[4:8])[0]
            p += 2 + struct.unpack(">H", body[p:p + 2])[0]
            pub_len = struct.unpack(">H", body[p:p + 2])[0]
            idx, alg, attrs, _pol, dsize = struct.unpack(">IHIHH", body[p + 2:p + 2 + pub_len])
            assert alg == tpmseal.TPM_ALG_SHA256
            if idx in self.nv:
                return 0x14C, b""
            self.nv[idx] = {"counter": bool(attrs & 0x10), "attrs": attrs, "size": dsize, "value": None,
                            "locked": False}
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
            assert not slot["counter"]
            if slot["locked"]:
                return tpmseal.RC_NV_LOCKED, b""
            p = 8 + 4 + struct.unpack(">I", body[8:12])[0]
            n = struct.unpack(">H", body[p:p + 2])[0]
            data, off = body[p + 2:p + 2 + n], struct.unpack(">H", body[p + 2 + n:p + 4 + n])[0]
            assert off == 0 and n <= slot["size"]
            slot["value"] = data + (slot["value"] or b"\0" * slot["size"])[n:]
            return 0, b""
        if cc == tpmseal.CC_NV_WRITELOCK:
            if slot["attrs"] & tpmseal.TPMA_NV_WRITEDEFINE and slot["value"] is not None:
                slot["locked"] = True
                return 0, b""
            return 0x149, b""
        if cc == tpmseal.CC_NV_READ:
            if slot["value"] is None:
                return tpmseal.RC_NV_UNINITIALIZED, b""
            if slot["counter"]:
                return 0, struct.pack(">I", 10) + struct.pack(">H", 8) + struct.pack(">Q", slot["value"]) + b"\0" * 5
            data = slot["value"][:struct.unpack(">H", body[-4:-2])[0]]
            return 0, struct.pack(">I", 2 + len(data)) + struct.pack(">H", len(data)) + data + b"\0" * 5
        return 0x143, b""


class _WithTPM(unittest.TestCase):
    """Un TPM falso para el contador y los índices de la marca; el sobre de la llave de la marca, doblado (sellar y
    abrir con el TPM de verdad lo prueba el lab con swtpm)."""

    def setUp(self):
        super().setUp()
        self.tpm = FakeTPM()

        def raw(cls, **kw):
            def make(*a, **k):
                obj = cls(*a, **{**kw, **k})
                obj._xfer = self.tpm.xfer
                return obj
            return make
        self.counter = raw(tpmseal.NVCounter)(device="/dev/fake-tpm")
        mark = raw(tpmseal.NVMark)
        for p in (mock.patch.object(tpmseal, "available", lambda: True),
                  mock.patch.object(tpmseal, "_nv_raw", raw(tpmseal.NVCounter, device="/dev/fake-tpm")),
                  mock.patch.object(tpmseal, "_mark_raw", lambda: mark(tpmseal.PURGE_INDEX, "/dev/fake-tpm",
                                                                      size=tpmseal.MARK_SIZE)),
                  mock.patch.object(tpmseal, "_key_raw", lambda: mark(tpmseal.PURGE_KEY_INDEX, "/dev/fake-tpm",
                                                                     size=tpmseal.PURGE_KEY_SIZE,
                                                                     attrs=tpmseal.NV_KEY_ATTRS)),
                  mock.patch.object(tpmseal, "_seal_kp", lambda kp: b"AK1" + kp),
                  mock.patch.object(tpmseal, "_unseal_kp", lambda blob: blob[3:]),
                  mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")),
                  mock.patch.dict(tpmseal._kp_cache, {}, clear=True),
                  mock.patch.dict(tpmseal._nv, {"counter": self.counter, "why": None})):
            p.start()
            self.addCleanup(p.stop)

    def sealed(self, times=3):
        self.counter.ensure()
        for _ in range(times - 1):
            self.counter.increment()
        self.assertTrue(tpmseal.ensure_mark_indices())

    def reboot(self):
        self.tpm.reset += 1
        tpmseal._kp_cache.clear()


class TheTPMKnowsAboutAStopWithAPermit(_WithTPM):
    def test_a_machine_that_sealed_and_lost_its_state_is_forged(self):
        self.sealed()
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_the_key_of_the_mark_is_written_once_and_locked(self):
        self.sealed()
        key = tpmseal._key_raw()
        self.assertTrue(key.shaped())
        self.assertTrue(key.public()[0] & tpmseal.TPMA_NV_WRITELOCKED)
        self.assertTrue(tpmseal.ensure_mark_indices())                      # otra vez: no la cambia
        self.assertEqual(self.tpm.nv[tpmseal.PURGE_KEY_INDEX]["value"], key.read_bytes())

    def test_removed_with_a_permit_and_installed_again_in_the_same_boot_is_a_first_time(self):
        self.sealed()
        self.assertTrue(tpmseal.mark_purged(tpmseal.nv_read()))
        self.assertEqual(tpmseal.permit_mark(3), "same")
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_installed_again_after_another_boot_is_a_reinstallation(self):
        self.sealed()
        tpmseal.mark_purged(tpmseal.nv_read())
        self.reboot()
        self.assertEqual(tpmseal.permit_mark(3), "older")
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "reinstalled")

    def test_once_the_new_gate_seals_the_mark_is_worth_nothing(self):
        self.sealed()
        tpmseal.mark_purged(tpmseal.nv_read())
        self.counter.increment()
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_mark_not_made_with_the_key_is_worth_nothing(self):
        self.sealed()
        mark = tpmseal._mark_raw()
        for planted in (struct.pack(">IQ", self.tpm.reset, 3), struct.pack(">I", self.tpm.reset) + b"\0" * 8,
                        struct.pack(">Q", 3) + b"\0" * 4):
            with self.subTest(planted=planted.hex()):
                mark.write_bytes(planted)
                self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_mark_from_a_later_boot_than_this_one_is_worth_nothing(self):
        """Una marca con la llave buena pero con un resetCount mayor que el de ahora no la dejó ningún arranque."""
        self.sealed()
        kp = tpmseal._kp()
        tpmseal._mark_raw().write_bytes(tpmseal._mark_value(kp, tpmseal.nv_read(), self.tpm.reset + 1))
        self.assertIsNone(tpmseal.permit_mark(tpmseal.nv_read()))
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_mark_index_with_another_shape_is_worth_nothing(self):
        self.sealed()
        tpmseal.mark_purged(tpmseal.nv_read())
        self.tpm.nv[tpmseal.PURGE_INDEX]["attrs"] |= 0x00000002                # OWNERWRITE
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_key_index_not_locked_is_worth_nothing(self):
        self.sealed()
        tpmseal.mark_purged(tpmseal.nv_read())
        self.tpm.nv[tpmseal.PURGE_KEY_INDEX]["locked"] = False
        tpmseal._kp_cache.clear()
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
        self.assertIsNone(tpmseal.permit_mark(3))

    def test_with_the_owner_password_set_nothing_is_defined_and_nothing_is_forged(self):
        real = self.tpm.xfer

        def owner_locked(cmd):
            if struct.unpack(">I", cmd[6:10])[0] == tpmseal.CC_NV_DEFINE:
                return 0x9A2, b""                                            # TPM_RC_BAD_AUTH
            return real(cmd)
        self.tpm.xfer = owner_locked
        self.assertFalse(tpmseal.ensure_mark_indices())
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")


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
        self.assertEqual(self._stopping(permit, transaction=True), [7])

    def test_a_restart_with_the_permit_used_but_no_package_running_does_not(self):
        permit = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez", "until": time.time() + 600,
                  "used_at": time.time(), "gate": True}
        self.assertEqual(self._stopping(permit), [])

    def test_a_permit_not_used_or_expired_does_not(self):
        base = {"what": "remove", "to": None, "by": "mperez", "gate": True}
        self.assertEqual(self._stopping({**base, "until": time.time() + 600, "used_at": None}, transaction=True), [])
        self.assertEqual(self._stopping({**base, "until": time.time() - 1, "used_at": time.time() - 900},
                                        transaction=True), [])

    def test_without_a_permit_nor_a_package_removal_it_does_not(self):
        self.assertEqual(self._stopping(transaction=True), [])           # con cuentas, la transacción sola no basta
        self.assertEqual(self._stopping(accounts_=False), [])

    def test_a_downgrade_permit_used_marks_it_too(self):
        permit = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez", "until": time.time() + 600,
                  "used_at": time.time(), "gate": True}
        self.start()
        self.k.permits["downgrade"] = permit
        self.k._auth_nv = 7
        marked = []
        with mock.patch.object(tpmseal, "state_commit", lambda obj: None), \
                mock.patch.object(tpmseal, "nv_read", lambda: 7), \
                mock.patch.object(tpmseal, "mark_purged", lambda v: marked.append(v) or True), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()
        self.assertEqual(marked, [7])

    def test_without_accounts_a_package_transaction_of_arx_is_enough(self):
        self.assertEqual(self._stopping(accounts_=False, transaction=True), [7])

    def test_the_permit_check_of_the_package_is_what_uses_it(self):
        self.start()
        self.k.permits["remove"] = {"what": "remove", "to": None, "by": "mperez", "until": time.time() + 600,
                                    "used_at": None, "gate": True}
        self.assertTrue(self.ask({"op": "permit_check", "what": "remove"})["permit"])
        self.assertFalse(self.k._purging())                                       # sin el paquete en marcha, no
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.assertTrue(self.k._purging())
        self.assertIn("reseal", json.loads((config.state_dir() / accounts.GATE_STATE).read_text()))


class TheGateWithATPM(_WithTPM, _Gate):
    """El gate de verdad (el del arnés), con el TPM falso: lo que hace con la marca al pararse y al arrancar."""

    def setUp(self):
        super().setUp()
        tpmseal._keys.clear()
        self.addCleanup(tpmseal._keys.clear)
        self.prog = ["a" * 64, "0.1.2"]
        p = mock.patch.object(selfprotect, "_program_id", lambda: list(self.prog))
        p.start()
        self.addCleanup(p.stop)
        self.counter.ensure()                     # el contador del gate (nv_counter lo crea en su primer uso)

    def _stop_with(self, what):
        self.start()
        self.assertTrue(tpmseal.ensure_mark_indices())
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

    def test_removed_with_a_permit_and_installed_again_in_the_same_boot(self):
        self._stop_with("remove")
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self._restart()
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual([e for e in self.k.events if e["action"] in ("self_state_gone", "self_state_reinstalled",
                                                                       "self_state_tampered")], [])
        self.assertTrue(self.k._auth_summary()["purged"])

    def test_after_another_boot_it_is_a_reinstallation_high_and_strict(self):
        self._stop_with("remove")
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self._loosen()
        self.reboot()
        self._restart()
        self.assertEqual(self.k.auth_seal, "reinstalled")
        ev = [e for e in self.k.events if e["action"] == "self_state_reinstalled"]
        self.assertEqual([x["sev"] for x in selfprotect.findings(ev)], ["high"])
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_gone"], [])
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)        # nada que afloje
        self.assertTrue(self.k._auth_summary()["purged"])

    def test_without_a_stop_with_a_permit_it_is_forged(self):
        self.start()
        self.assertTrue(tpmseal.ensure_mark_indices())
        self.k.close()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self._restart()
        self.assertEqual(self.k.auth_seal, "forged")
        self.assertFalse(self.k._auth_summary()["purged"])

    def test_back_to_the_same_version_in_the_same_boot_after_a_downgrade_takes_the_disk(self):
        self._stop_with("downgrade")
        self._loosen()                                                            # lo de la otra versión
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], False)
        self.assertFalse(selfprotect.settings(self.k.cfg)["enabled"])            # y es lo que aplica (W4)

    def test_after_another_boot_the_same_version_compares_with_what_was_sealed(self):
        self._stop_with("downgrade")
        self._loosen()
        self.reboot()
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)
        self.assertEqual([e["action"] for e in self.k.events if e["action"] == "self_reseal_unused"],
                         ["self_reseal_unused"])
        self.assertTrue(selfprotect.settings(selfprotect.gate_config())["enabled"])

    def test_a_restart_with_the_permit_used_and_no_package_compares_with_what_was_sealed(self):
        self.start()
        self.assertTrue(tpmseal.ensure_mark_indices())
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez",
                                       "until": time.time() + 600, "used_at": None, "gate": True}
        self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
        self.k.close()                                                            # systemctl restart, sin paquete
        self._loosen()
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)

    def test_another_version_installed_takes_the_disk_whatever_the_boot(self):
        self._stop_with("downgrade")
        self._loosen()
        self.reboot()
        self.prog = ["b" * 64, "0.1.2"]
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], False)


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · lim-confianza · revisión de L3, «reiniciar el gate»: el estado del gate sellado con TPM2 (MAC con llave sellada
a los PCR + contador monotónico de la NVRAM), con degradación limpia sin TPM.

Lo de verdad (systemd-creds y TPM2_NV_* contra un TPM) se probó con swtpm (vtpm proxy) en una VM Debian 13 propia:
sellar/abrir con PCR 7, otro nombre no abre, el contador sube y no baja, un estado restaurado de antes sale
«rolled_back», uno reescrito «forged», y un corte entre escribir y subir el contador se iguala. Aquí, la lógica con un
contador simulado y la integración con el gate."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx import config, tpmseal  # noqa: E402


class FakeTPM:
    """Lo justo de un TPM 2.0 para el contador: NV_ReadPublic, NV_DefineSpace, NV_Increment y NV_Read, con sus códigos
    de respuesta, sobre los bytes que manda NVCounter (así se prueba también el empaquetado)."""

    def __init__(self):
        self.nv: dict[int, int | None] = {}

    def xfer(self, cmd: bytes):
        tag, size, cc = struct.unpack(">HII", cmd[:10])
        assert size == len(cmd)
        body = cmd[10:]
        if cc == tpmseal.CC_NV_READPUBLIC:
            idx = struct.unpack(">I", body[:4])[0]
            return (0, b"") if idx in self.nv else (0x18B, b"")
        if cc == tpmseal.CC_NV_DEFINE:
            assert struct.unpack(">I", body[:4])[0] == tpmseal.TPM_RH_OWNER
            auth_len = struct.unpack(">I", body[4:8])[0]
            p = 8 + auth_len
            p += 2 + struct.unpack(">H", body[p:p + 2])[0]          # auth del índice (vacía)
            pub_len = struct.unpack(">H", body[p:p + 2])[0]
            idx, alg, attrs, pol, dsize = struct.unpack(">IHIHH", body[p + 2:p + 2 + pub_len])
            assert (alg, attrs & 0xF0, dsize) == (tpmseal.TPM_ALG_SHA256, 0x10, 8)
            if idx in self.nv:
                return 0x14C, b""     # TPM_RC_NV_DEFINED
            self.nv[idx] = None
            return 0, b""
        idx = struct.unpack(">I", body[4:8])[0]
        if idx not in self.nv:
            return 0x18B, b""
        if cc == tpmseal.CC_NV_INCREMENT:
            self.nv[idx] = (self.nv[idx] or 0) + 1
            return 0, b""
        if cc == tpmseal.CC_NV_READ:
            if self.nv[idx] is None:
                return tpmseal.RC_NV_UNINITIALIZED, b""
            return 0, struct.pack(">I", 10) + struct.pack(">H", 8) + struct.pack(">Q", self.nv[idx]) + b"\0" * 5
        return 0x143, b""


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            os.makedirs(os.environ[k])
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.tpm = FakeTPM()
        counter = tpmseal.NVCounter(device="/dev/fake-tpm")
        counter._xfer = self.tpm.xfer
        for p in (mock.patch.dict(tpmseal._state, {"available": True}),
                  mock.patch.dict(tpmseal._nv, {"counter": counter, "why": None}),
                  mock.patch.dict(tpmseal._keys, {}, clear=True),
                  # sin systemd-creds aquí: el sobre es «plain», pero el contador es el del TPM simulado
                  mock.patch.object(tpmseal, "sealed_kind", lambda blob: "tpm2")):
            p.start()
            self.addCleanup(p.stop)
        self.counter = counter


class Counter(Base):
    def test_the_counter_is_created_once_and_only_goes_up(self):
        self.assertFalse(self.counter.defined())
        self.assertEqual(self.counter.ensure(), 1)
        self.assertEqual(self.counter.ensure(), 1)
        self.assertEqual(self.counter.increment(), 2)
        self.assertEqual(self.counter.read(), 2)


class SealedState(Base):
    def test_ok_forged_rolled_back_and_a_cut(self):
        self.counter.ensure()
        st = tpmseal.state_seal("arx-gate-auth", {"counters": {"ana": 5}})
        tpmseal.state_commit(st)
        self.assertEqual(tpmseal.state_open("arx-gate-auth", st)[0], "ok")
        old = json.loads(json.dumps(st))
        st2 = tpmseal.state_seal("arx-gate-auth", {"counters": {"ana": 9}})
        tpmseal.state_commit(st2)
        self.assertEqual(tpmseal.state_open("arx-gate-auth", old)[0], "rolled_back")
        forged = json.loads(json.dumps(st2))
        forged["counters"]["ana"] = 0
        self.assertEqual(tpmseal.state_open("arx-gate-auth", forged)[0], "forged")
        cut = tpmseal.state_seal("arx-gate-auth", {"counters": {"ana": 10}})   # escrito; el contador, sin subir
        self.assertEqual(tpmseal.state_open("arx-gate-auth", cut)[0], "ok")
        self.assertEqual(self.counter.read(), cut["tpm"]["nv"])

    def test_without_a_tpm_it_degrades_cleanly(self):
        with mock.patch.dict(tpmseal._state, {"available": False}), \
                mock.patch.dict(tpmseal._nv, {"counter": None, "why": "no TPM device"}), \
                mock.patch.object(tpmseal, "sealed_kind", lambda blob: "plain"):
            tpmseal._keys.clear()
            st = tpmseal.state_seal("arx-gate-auth", {"counters": {"ana": 1}})
            self.assertIsNone(st["tpm"]["nv"])
            self.assertEqual(tpmseal.state_open("arx-gate-auth", st)[0], "plain")
            blob = tpmseal.seal("x", b"secret")
            self.assertEqual(tpmseal.unseal("x", blob), b"secret")


class GateRestart(unittest.TestCase):
    """El gate: un estado restaurado de una copia anterior se dice en crítico, y tras arrancar no vale ningún código de
    una ventana anterior (con o sin TPM)."""

    def setUp(self):
        from test_0112_cuentas_gate import _Gate
        self.g = type("G", (_Gate,), {"runTest": lambda s: None})()
        self.g.setUp()
        self.addCleanup(self.g.doCleanups)
        self.tpm = FakeTPM()
        counter = tpmseal.NVCounter(device="/dev/fake-tpm")
        counter._xfer = self.tpm.xfer
        for p in (mock.patch.dict(tpmseal._state, {"available": True}),
                  mock.patch.dict(tpmseal._nv, {"counter": counter, "why": None}),
                  mock.patch.dict(tpmseal._keys, {}, clear=True),
                  mock.patch.object(tpmseal, "sealed_kind", lambda blob: "tpm2")):
            p.start()
            self.addCleanup(p.stop)
        counter.ensure()
        self.counter = counter

    def path(self):
        from arx import accounts
        return config.state_dir() / accounts.GATE_STATE

    def test_a_state_restored_from_an_older_copy_is_critical(self):
        k = self.g.start()
        self.assertEqual(json.loads(self.path().read_text())["tpm"]["kind"], "tpm2")
        old = self.path().read_bytes()
        k.close()                                   # parada en orden: otra época del contador
        self.path().write_bytes(old)                # root, con el servidor parado, pone la copia de antes
        k2 = self.g.start()
        self.assertEqual(k2.auth_seal, "rolled_back")
        self.assertTrue(any(e["action"] == "self_state_tampered" and e.get("what") == ["rolled_back"]
                            for e in k2.events))

    def test_after_a_restart_a_code_from_a_previous_window_does_not_open(self):
        from arx import accounts, totp
        k = self.g.start()
        name = "mperez"
        step = int(accounts._now() // totp.STEP_S)
        self.assertGreaterEqual(int(k.auth["counters"][name]), step - 1)
        k.close()

"""0.1.2 · lim-confianza · cuarta revisión de L3 (A1, M1, M2, B1, B2): regresión de los casos de la cuarta ronda. Lo del
TPM, contra el TPM de mentira con su
criptografía (_tpm2fake); lo real se probó contra swtpm en la VM Debian 13 propia."""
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

import _pgptest  # noqa: E402
from _tpm2fake import FakeTPM2, patch_tpm  # noqa: E402

from arx import openpgp, tpmseal as T  # noqa: E402


class _Faulty:
    """El transporte del TPM de mentira con errores a voluntad: `rc` para el comando `cc` las `times` veces siguientes
    (None: siempre) y `flip` (un bit de la respuesta de Unseal cambiado)."""

    def __init__(self, fake: FakeTPM2):
        self.fake, self.rc, self.cc, self.times, self.flip = fake, None, None, 0, False

    def __call__(self, _t, cmd: bytes) -> bytes:
        cc = struct.unpack(">I", cmd[6:10])[0]
        if self.rc is not None and cc == self.cc and (self.times is None or self.times > 0):
            if self.times is not None:
                self.times -= 1
            return struct.pack(">HII", T.TPM_ST_NO_SESSIONS, 10, self.rc)
        out = self.fake.raw(cmd)
        if self.flip and cc == T.CC_UNSEAL:
            out = out[:-40] + bytes([out[-40] ^ 1]) + out[-39:]
        return out


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp(prefix="arx-r4-")
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d})
        p.start()
        self.addCleanup(p.stop)
        self.fake = FakeTPM2()
        self.net = _Faulty(self.fake)
        patch_tpm(self, self.fake, raw=self.net)


class A1_TransientIsNotLost(Base):
    """Un aviso pasajero del TPM (RETRY, TESTING) al abrir o sellar se reintenta; nunca se rota la llave ni se sella en
    claro por él."""

    def test_a_tampered_answer_is_still_refused(self):
        blob = T.seal("arx-gate-auth", b"k" * 32, pcrs="7")
        self.net.flip = True
        with self.assertRaises(T.SealUnavailable):    # no es «no abre»: se reintenta
            T.unseal("arx-gate-auth", blob)

    def test_a_retry_while_opening_the_gate_key_is_retried(self):
        st = T.state_seal("arx-gate-auth", {"a": 1})
        T.state_key_commit("arx-gate-auth")           # el estado ya escrito: la llave pasa a ser la suya (U5)
        T._keys.clear()
        self.net.rc, self.net.cc, self.net.times = 0x922, T.CC_CREATE_PRIMARY, 2     # TPM_RC_RETRY, dos veces
        self.assertEqual(T._state_key("arx-gate-auth", create=True)[1], "tpm2")
        T._keys.clear()
        self.assertEqual(T.state_open("arx-gate-auth", st)[0], "ok")

    def test_a_tpm_that_keeps_answering_retry_is_unavailable_not_lost(self):
        st = T.state_seal("arx-gate-auth", {"a": 1})
        T.state_key_commit("arx-gate-auth")           # el estado ya escrito: la llave pasa a ser la suya (U5)
        key_file = T._key_path("arx-gate-auth")
        before = key_file.read_bytes()
        T._keys.clear()
        self.net.rc, self.net.cc, self.net.times = 0x90A, T.CC_CREATE_PRIMARY, None  # TESTING, sin fin
        self.assertEqual(T._state_key("arx-gate-auth", create=True), (None, "unavailable"))
        self.assertEqual(key_file.read_bytes(), before)                              # ni rotada
        self.assertEqual(T.state_open("arx-gate-auth", st)[0], "unavailable")         # ni «forged»
        with self.assertRaises(T.SealUnavailable):
            T.state_seal("arx-gate-auth", {"a": 2})                                   # ni escrita sin el TPM
        self.assertNotIn("arx-gate-auth", T._keys)                                    # ni recordada
        self.net.rc = None
        self.assertEqual(T.state_open("arx-gate-auth", st)[0], "unavailable")         # en BUSY_TTL_S, sin preguntarle
        T._busy["until"] = 0.0
        self.assertEqual(T.state_open("arx-gate-auth", st)[0], "ok")                  # vuelve el TPM: bueno

    def test_sealing_never_falls_back_to_plain_with_a_tpm(self):
        self.net.rc, self.net.cc, self.net.times = 0x90A, T.CC_CREATE_PRIMARY, 1
        self.assertEqual(T.sealed_kind(T.seal("x", b"secreto", pcrs="7")), "tpm2")     # reintentado
        self.net.times = None
        with self.assertRaises(T.SealUnavailable):
            T.seal("x", b"secreto", pcrs="7")
        with mock.patch.object(T, "available", lambda: False):
            with self.assertRaises(T.SealUnavailable):
                T.seal("x", b"secreto", pcrs="7", require_tpm=True)                    # lo que ya era del TPM
            self.assertEqual(T.sealed_kind(T.seal("x", b"secreto", pcrs="7")), "plain")  # sin TPM nunca hubo

    def test_only_definitive_failures_rotate(self):
        st = T.state_seal("arx-gate-auth", {"a": 1})
        with T._Tpm("/dev/fake-tpmrm0") as t:          # otro arranque medido: el PCR 7 cambia (POLICY_FAIL)
            t.run(0x182, [7], struct.pack(">IH", 1, T.TPM_ALG_SHA256) + b"\x11" * 32, pw=True)
        T._keys.clear()
        self.assertEqual(T.state_open("arx-gate-auth", st)[0], "key_lost")
        self.assertEqual(T._state_key("arx-gate-auth", create=True)[1], "lost")       # ahora sí se rota

    def test_the_error_classes(self):
        self.assertTrue(T.TPMError(0x922).transient)
        self.assertTrue(T.TPMError(0x90A).transient)
        self.assertTrue(T.TPMError(0x920).transient)
        self.assertFalse(T.TPMError(0x922).definitive)
        self.assertTrue(T.TPMError(0x99D).definitive)    # POLICY_FAIL, sesión 1
        self.assertTrue(T.TPMError(0x15F | 0x080).definitive)   # INTEGRITY con número de parámetro
        self.assertFalse(T.TPMError(-1, "short").transient or T.TPMError(-1, "short").definitive)

    def test_a_negative_probe_is_not_remembered_forever(self):
        self.net.rc, self.net.cc, self.net.times = 0x101, T.CC_CREATE_PRIMARY, 1     # TPM_RC_FAILURE una vez
        T._state.update(available=None)
        self.assertFalse(T.available())
        self.assertTrue(T.available() is False)
        T._state["at"] -= T.NEGATIVE_TTL_S + 1
        self.assertTrue(T.available())

    def test_the_nv_counter_failure_is_not_sticky(self):
        calls = {"n": 0}

        def ensure(self_):
            calls["n"] += 1
            if calls["n"] == 1:
                raise T.TPMError(0x923, "NV_UNAVAILABLE")
            return 1
        with mock.patch.dict(T._nv, {"counter": None, "why": None, "at": 0.0}), \
                mock.patch.object(T.NVCounter, "ensure", ensure):
            self.assertIsNone(T.nv_counter())
            self.assertIsNone(T.nv_counter())          # dentro del plazo, no se insiste
            T._nv["at"] -= T.NEGATIVE_TTL_S + 1
            self.assertIsNotNone(T.nv_counter())


class M1_TheSealedObjectNeedsArxsAuthValue(Base):
    """Un proceso al que el LSM deja hablar con el TPM (systemd-executor, tpm2-abrmd y lo que se cuele por ellos) ya no
    abre lo que sella Arx: el objeto pide además PolicyAuthValue con un valor que solo leen el guardián y el gate."""

    def test_without_the_auth_value_it_does_not_open(self):
        blob = T.seal("arx-gate-auth", b"llave", pcrs="7")
        self.assertEqual(json.loads(blob.split(b"\n", 1)[1])["auth"], 1)
        self.assertTrue(os.path.exists(T.auth_path()))
        self.assertEqual(oct(os.stat(T.auth_path()).st_mode & 0o777), "0o600")
        good = T.auth_path().read_bytes()
        T.auth_path().write_bytes(b"\x00" * 32)                       # quien no sabe el valor (otro proceso)
        with self.assertRaises(T.SealGone):
            T.unseal("arx-gate-auth", blob)
        T.auth_path().write_bytes(good)
        self.assertEqual(T.unseal("arx-gate-auth", blob), b"llave")
        with mock.patch("builtins.open", side_effect=PermissionError(1, "denied by the LSM")):
            with self.assertRaises(T.SealUnavailable):                # el LSM se lo niega: pasajero, no perdido
                T._auth_value(create=False)
        os.unlink(T.auth_path())
        with self.assertRaises(T.SealGone):
            T.unseal("arx-gate-auth", blob)

    def test_the_policy_digest(self):
        import hashlib
        zero = b"\0" * 32
        self.assertEqual(T.pcr_policy(T.TPM_ALG_SHA256, [], [], auth_value=True),
                         hashlib.sha256(zero + struct.pack(">I", 0x16B)).digest())

    def test_the_lsm_program_for_arx_only_files(self):
        from arx.modules import bpflsm
        off = {"f_inode": 32, "i_ino": 64, "i_sb": 40, "s_dev": 16, "tgid": 0}
        code = bpflsm.arxfile_program(off, 3, 4, 5)
        imms = {struct.unpack_from("<i", code, i + 4)[0] for i in range(0, len(code), 8)}
        self.assertIn(bpflsm.ARXFILE_MARK, imms)
        self.assertIn(bpflsm.ROLE_CHILD, imms)
        self.assertEqual(len({bpflsm.ARXFILE_MARK, bpflsm.DEV_MARK, bpflsm.SECRET_MARK, bpflsm.CG_MARK,
                              bpflsm.PTRACE_MARK}), 5)
        g = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        g.arxfiles_fd, g.arxfiles = 9, {}
        calls = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls.append(("+", k, v))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: calls.append(("-", k))):
            g.protect_arx_files([((8 << 20) | 1, 77)])
            g.protect_arx_files([])
        self.assertEqual(calls[0], ("+", struct.pack("<Q", 77), struct.pack("<I", (8 << 20) | 1)))
        self.assertEqual(calls[1], ("-", struct.pack("<Q", 77)))
        from arx.modules import selfprotect
        f = selfprotect.findings([{"action": "self_denied", "sender": 9, "comm": "cat", "uid": 0, "sig": 251,
                                   "n": 1}])[0]
        self.assertIn("llave que abre lo que Arx sella", f["detail"])

    def test_only_signed_intact_package_executables_are_allowed(self):
        from arx.modules import tpmusers
        d = tempfile.mkdtemp(prefix="arx-r4m-")
        self.addCleanup(shutil.rmtree, d, True)
        own = os.path.join(d, "tpm2-abrmd")
        with open(own, "w") as f:
            f.write("#!/bin/sh\n")
        from arx.modules import bpflsm
        # con generación (ext4, xfs, btrfs): el directorio temporal de la prueba puede no darla (tmpfs, macOS), y sin
        # ella no pasa nunca (rev-gatepin14, N2; lo prueba test_0112_gatepin9)
        with mock.patch.object(tpmusers, "EXES", (("tpm2-abrmd", (own,)),)), \
                mock.patch.object(bpflsm, "file_generation_or_none", lambda fd: 1):
            with mock.patch.object(tpmusers, "verdict", lambda p: False):
                self.assertEqual(tpmusers.allowed_exes(), {})          # un binario puesto a mano en la ruta: no
            with mock.patch.object(tpmusers, "verdict", lambda p: None):
                self.assertEqual(tpmusers.allowed_exes(), {})          # sin veredicto todavía: tampoco
            with mock.patch.object(tpmusers, "verdict", lambda p: True):
                self.assertEqual(list(tpmusers.allowed_exes().values()), ["tpm2-abrmd"])
        from arx.modules import provenance
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(provenance, "package_of", lambda p: None):
            self.assertFalse(tpmusers.signed_intact(own))              # de ningún paquete
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(provenance, "package_of", lambda p: "tpm2-abrmd"), \
                mock.patch.object(provenance, "intact", lambda p, pkg: False):
            self.assertFalse(tpmusers.signed_intact(own))              # cambiado
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(provenance, "package_of", lambda p: "tpm2-abrmd"), \
                mock.patch.object(provenance, "intact", lambda p, pkg: True), \
                mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (True, "debian")):
            self.assertTrue(tpmusers.signed_intact(own))


class A1_TheGateWaitsForTheTpm(unittest.TestCase):
    """El gate que arranca con el TPM sin contestar: ni crítico ni «forged»; lo remoto espera hasta comprobarlo, y al
    volver el TPM se comprueba y se levanta."""

    def setUp(self):
        from test_0112_cuentas_gate import _Gate
        from test_0112_lim_confianza_tpm import FakeTPM
        self.g = type("G", (_Gate,), {"runTest": lambda s: None})()
        self.g.setUp()
        self.addCleanup(self.g.doCleanups)
        tpm = FakeTPM()
        counter = T.NVCounter(device="/dev/fake-tpm")
        counter._xfer = tpm.xfer
        p = mock.patch.dict(T._nv, {"counter": counter, "why": None})
        p.start()
        self.addCleanup(p.stop)
        self.fake = FakeTPM2()
        self.net = _Faulty(self.fake)
        patch_tpm(self, self.fake, raw=self.net)
        counter.ensure()

    def test_unavailable_then_back(self):
        from arx import accounts
        from arx.modules import selfprotect
        k = self.g.start()
        k.close()
        T._keys.clear()
        self.net.rc, self.net.cc, self.net.times = 0x922, T.CC_CREATE_PRIMARY, None
        k2 = self.g.start()
        self.assertEqual(k2.auth_seal, "unavailable")
        self.assertFalse(any(e["action"] in ("self_state_tampered", "self_state_key_lost") for e in k2.events))
        self.assertTrue(any(e["action"] == "self_state_unchecked" for e in k2.events))
        self.assertEqual(selfprotect.findings([{"action": "self_state_unchecked", "at": 0}])[0]["sev"], "high")
        req = {"account": "mperez", "perm": "read", "channel": "telegram", "code": "000000", "mode": "code"}
        self.assertEqual(accounts.verify_request(k2.accts, k2.auth, req)[0], "locked")
        self.net.rc = None
        T._busy["until"] = 0.0                       # pasado BUSY_TTL_S (la recomprobación llega a los AUTH_RECHECK_S)
        k2._recheck_auth(now=10 ** 10)
        self.assertEqual(k2.auth_seal, "ok")
        self.assertNotIn("prudent", k2.auth)
        self.assertNotEqual(accounts.verify_request(k2.accts, k2.auth, req)[0], "locked")


class B1_NoEnvironmentPicksTheTpm(unittest.TestCase):
    def test_arx_tpm_device_is_ignored(self):
        with mock.patch.dict(os.environ, {"ARX_TPM_DEVICE": "/tmp/not-a-tpm"}), \
                mock.patch.object(T, "TEST_DEVICE", None), mock.patch.object(T, "DEVICES", ("/nonexistent/tpm",)):
            self.assertIsNone(T._device())


class B2_TheSealedCopyWhenTheDiskKeyringIsOverTheCap(unittest.TestCase):
    """Un llavero del disco que pasa del tope de revocaciones se deja fuera y vale la copia de Arx (con su revocación)."""

    def test_disk_keyring_over_the_cap_and_the_sealed_copy(self):
        k = _pgptest.Key(b"\x21" * 32)
        blob = b"\x99" + struct.pack(">H", len(k.body)) + k.body
        rev = k._sig(0x20, blob, 1_760_000_000, _pgptest._sub(29, b"\x02"))
        good = k.keyring()
        base = bytearray(k._sig(0x20, blob, 1_700_000_000, _pgptest._sub(29, b"\x02")))
        extra = b"".join(bytes(base[:-3]) + (i + 1).to_bytes(3, "big") for i in range(openpgp.MAX_REVOCATIONS + 1))
        self.assertEqual(openpgp.merge_certs([good + extra, good + rev]), [])          # sin fuente de confianza: T2
        got = openpgp.merge_certs([good + extra, good + rev], trusted=1)
        self.assertEqual(len(got), 1)
        self.assertIsNotNone(got[0].revoked_at)                                        # la revocación de la copia
        ok = openpgp.merge_certs([good + extra, good], trusted=1)
        self.assertEqual(len(ok), 1)
        self.assertIsNone(ok[0].revoked_at)                                            # y la llave buena, vale
        few = b"".join(bytes(base[:-3]) + (i + 1).to_bytes(3, "big") for i in range(3))
        both = openpgp.merge_certs([good + few + rev, good], trusted=1)
        self.assertIsNotNone(both[0].revoked_at)                                       # dentro del tope, todo cuenta


class A1_TheTotpKeyIsNotReplacedOnATransientFailure(Base):
    """La llave de datos del fichero de secretos TOTP del gate (pista cuentas: 32 octetos sellados con tpmseal en
    gate-totp.key): un fallo pasajero del TPM al abrirla no la sustituye por otra (se perderían los secretos); al volver
    el TPM, abre la misma."""

    def test_the_sealed_key_survives_a_transient_failure(self):
        from arx.modules import selfprotect
        key = selfprotect.totp_data_key(create=True)
        self.assertEqual(len(key), 32)
        path = selfprotect._totp_key_path()
        before = path.read_bytes()
        self.assertEqual(T.sealed_kind(before), "tpm2")
        self.net.rc, self.net.cc, self.net.times = 0x922, T.CC_CREATE_PRIMARY, None     # RETRY, sin fin
        self.assertIsNone(selfprotect.totp_data_key(create=True))                        # sin llave AHORA…
        self.assertEqual(path.read_bytes(), before)                                       # …y la de antes, intacta
        self.net.rc = None
        T._busy["until"] = 0.0                                                            # pasado BUSY_TTL_S
        self.assertEqual(selfprotect.totp_data_key(create=True), key)                    # vuelve el TPM: la misma


if __name__ == "__main__":
    unittest.main()

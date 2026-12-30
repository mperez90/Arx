"""0.1.3: el certificado de fábrica del TPM y su reto (tpmek). Los retos se abren aquí con la cuenta del lado del TPM
hecha en Python y, si swtpm está instalado, con ese TPM de verdad."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _swtpm  # noqa: E402
import _x509make as X  # noqa: E402

from arx import tpm_roots, tpmek, tpmseal as T, x509min  # noqa: E402

NAME = b"\0\x0b" + bytes(range(32))


def open_credential(key: X.Key, name: bytes, blob: bytes, hidden: bytes) -> bytes:
    """Lo que hace TPM2_ActivateCredential."""
    if key.kind == "rsa":
        size = 256
        em = pow(int.from_bytes(hidden, "big"), key.k["d"], key.k["n"]).to_bytes(size, "big")

        def mgf(seed, n):
            return b"".join(hashlib.sha256(seed + struct.pack(">I", i)).digest() for i in range(9))[:n]
        masked = em[33:]
        db = T._xor(masked, mgf(T._xor(em[1:33], mgf(masked, 32)), len(masked)))
        assert em[0] == 0 and db[:32] == hashlib.sha256(b"IDENTITY\0").digest()
        seed = db[32:].lstrip(b"\0")[1:]
    else:
        x, off = T._take2(hidden, 0)
        y, _ = T._take2(hidden, off)
        z = X.P256.mul2(0, key.d, (int.from_bytes(x, "big"), int.from_bytes(y, "big")))[0].to_bytes(32, "big")
        seed = T.kdfe(z, b"IDENTITY", x, key.public[2][0].to_bytes(32, "big"), 256)
    mac, off = T._take2(blob, 0)
    body = blob[off:]
    assert hmac.compare_digest(mac, hmac.new(T.kdfa(seed, b"INTEGRITY", b"", b"", 256), body + name,
                                             hashlib.sha256).digest())
    enc, last, out = tpmek._aes128(T.kdfa(seed, b"STORAGE", name, b"", 128)), bytes(16), b""
    for i in range(0, len(body), 16):
        part = body[i:i + 16]
        out += bytes(a ^ b for a, b in zip(part, enc(last), strict=False))
        last = part
    return T._take2(out, 0)[0]


class Credential(unittest.TestCase):
    def test_block_cipher_vector(self):
        got = tpmek._aes128(bytes(range(16)))(bytes.fromhex("00112233445566778899aabbccddeeff"))
        self.assertEqual(got.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")          # FIPS 197, apéndice C.1
        key, plain = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"), bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        with_iv = bytes(a ^ b for a, b in zip(tpmek._aes128(key)(bytes(range(16))), plain, strict=True))
        self.assertEqual(with_iv.hex(), "3b3fd92eb72dad20333449f8e83cfb4a")      # SP 800-38A, F.3.13

    def test_a_credential_opens_only_with_its_key_and_name(self):
        for kind in ("rsa", "ec"):
            with self.subTest(kind):
                key, secret = X.Key(kind), secrets.token_bytes(32)
                blob, hidden = tpmek.make_credential(key.public, NAME, secret)
                self.assertEqual(open_credential(key, NAME, blob, hidden), secret)
                with self.assertRaises(AssertionError):
                    open_credential(key, NAME[:-1] + b"\xff", blob, hidden)

    def test_other_keys_are_refused(self):
        p384 = x509min.CURVES["1.3.132.0.34"]
        for key in (("ec", p384, p384.g), ("rsa", 1 << 3071 | 1, 65537), ("ec", X.P256, (1, 1))):
            with self.assertRaises(ValueError):
                tpmek.make_credential(key, NAME, bytes(32))

    def test_certificates_one_after_another_with_padding(self):
        a, b = X.tlv(0x30, b"x" * 300), X.tlv(0x30, b"y")
        self.assertEqual(tpmek._ders(a + b + b"\xff" * 40), [a, b])
        self.assertEqual(tpmek._ders(a[:-1]), [])
        self.assertEqual(tpmek._ders(b"\0" * 9), [])


@unittest.skipUnless(shutil.which("swtpm"), "swtpm no está instalado")
class RealTpm(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(prefix="ek", dir="/tmp")            # un socket Unix: ruta corta
        path = f"{cls.dir.name}/s"
        cls.proc = _swtpm.launch(["socket", "--tpm2", "--tpmstate", f"dir={cls.dir.name}", "--server",
                                  f"type=unixio,path={path}", "--flags", "startup-clear"])
        cls.sock = socket.socket(socket.AF_UNIX)
        cls.sock.settimeout(60)
        end = time.monotonic() + 20
        while True:
            try:
                cls.sock.connect(path)
                break
            except OSError:
                if time.monotonic() > end or cls.proc.poll() is not None:
                    cls.tearDownClass()
                    raise unittest.SkipTest("swtpm no arrancó") from None
                time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        _swtpm.finish(cls.proc)
        cls.sock.close()
        cls.dir.cleanup()

    def setUp(self):
        def raw(_tpm, cmd):
            self.sock.sendall(cmd)
            out = b""
            while len(out) < 10 or len(out) < struct.unpack(">I", out[2:6])[0]:
                part = self.sock.recv(4096)
                if not part:
                    raise OSError("closed")
                out += part
            return out
        for p in (mock.patch.object(T, "TEST_DEVICE", "/dev/null"), mock.patch.object(T._Tpm, "_raw", raw),
                  mock.patch.dict(T._state, available=None)):
            p.start()
            self.addCleanup(p.stop)

    def write(self, index: int, data: bytes) -> None:
        with T._Tpm(T._device()) as t:
            try:
                t.run(0x122, [T.TPM_RH_OWNER, index], b"", pw=True)               # NV_UndefineSpace
            except T.TPMError:
                pass
            attrs = 0x00000002 | 0x00000004 | 0x00020000 | 0x00040000 | 0x02000000   # OWNER/AUTH WRITE/READ, NO_DA
            t.run(0x12A, [T.TPM_RH_OWNER], T._b2(b"") + T._b2(struct.pack(">IHI", index, 0x000B, attrs) + T._b2(b"")
                                                             + struct.pack(">H", len(data))), pw=True)
            for i in range(0, len(data), 512):
                t.run(0x137, [T.TPM_RH_OWNER, index], T._b2(data[i:i + 512]) + struct.pack(">H", i), pw=True)

    def endorse(self, kind: str, template: bytes | None = None, evict: bool = False, by=None, aia=None) -> bytes:
        """El certificado de prueba del EK de este TPM."""
        with T._Tpm(T._device()) as t:
            (h,), out = t.run(T.CC_CREATE_PRIMARY, [tpmek.RH_ENDORSEMENT],
                              T._b2(T._b2(b"") * 2) + T._b2(template or tpmek._template(kind)) + T._b2(b"")
                              + struct.pack(">I", 0), pw=True, out_handles=1)
            t.loaded.append(h)
            public, _ = T._take2(out, 0)
            if evict:
                t.run(0x120, [T.TPM_RH_OWNER, h], struct.pack(">I", tpmek.PERSISTENT[kind]), pw=True)
            key = ("rsa", int.from_bytes(public[-256:], "big"), 65537) if kind == "rsa" else \
                ("ec", X.P256, T.ecc_point(public))
        name, ca = by or ("maker", X.Key())
        return X.cert([("2.5.4.3", "ek")], key, [("2.5.4.3", name)], ca, at=int(time.time()), eku=("2.23.133.8.1",), aia=aia)

    def challenge(self, kind: str, cert: bytes) -> None:
        got = tpmek.read()
        self.assertEqual((got["kind"], got["cert"]), (kind, cert))
        secret = secrets.token_bytes(32)
        blob, hidden = tpmek.make_credential(x509min.Cert(cert).key, got["name"], secret)
        self.assertEqual(tpmek.activate(kind, cert, blob, hidden), secret)
        blob, hidden = tpmek.make_credential(x509min.Cert(cert).key, NAME, secret)
        self.assertIsNone(tpmek.activate(kind, cert, blob, hidden))
        with T._Tpm(T._device()) as t:                                             # no queda nada cargado
            _h, out = t.run(0x17A, [], struct.pack(">III", 1, 0x80000000, 8))      # GetCapability: manejadores
            self.assertEqual(struct.unpack(">I", out[5:9])[0], 0)

    def test_answers(self):
        self.assertIsNone(tpmek.read())                                            # sin certificado de fábrica
        rsa = self.endorse("rsa")
        self.write(tpmek.NV_CERT["rsa"], rsa + b"\xff" * 700)
        self.challenge("rsa", rsa)
        ecc = self.endorse("ecc", evict=True)                                      # con la llave ya puesta
        self.write(tpmek.NV_CERT["ecc"], ecc)
        extra = [X.tlv(0x30, bytes([i]) * 400) for i in range(3)]
        chain = b"".join(extra)
        self.write(tpmek.NV_CHAIN, chain[:700])
        self.write(tpmek.NV_CHAIN + 1, chain[700:])
        self.challenge("ecc", ecc)
        self.assertEqual(tpmek.read()["chain"], extra)
        other = X.cert([("2.5.4.3", "ek")], X.Key().public, [("2.5.4.3", "m")], X.Key(), at=int(time.time()))
        self.assertIsNone(tpmek.activate("ecc", other, b"", b""))                  # la llave no es la de este TPM

    def test_answers_with_the_template_of_the_maker(self):
        nonce = b"\x07" * 20
        base = tpmek._template("rsa").replace(struct.pack(">I", 0x000300B2), struct.pack(">I", 0x000304B2))
        self.write(tpmek.NV_CERT["rsa"] + 2, base[:-258] + T._b2(b""))
        self.write(tpmek.NV_CERT["rsa"] + 1, nonce)
        rsa = self.endorse("rsa", base[:-256] + nonce.ljust(256, b"\0"))
        self.write(tpmek.NV_CERT["rsa"], rsa)
        blob, hidden = tpmek.make_credential(x509min.Cert(rsa).key, tpmek.read()["name"], b"k" * 32)
        self.assertEqual(tpmek.activate("rsa", rsa, blob, hidden), b"k" * 32)

    def test_who_answers_for_the_chip(self):
        now = int(time.time())
        root, mid = X.Key(), X.Key()
        top = X.cert([("2.5.4.3", "top")], root.public, [("2.5.4.3", "top")], root, at=now, ca=True)
        middle = X.cert([("2.5.4.3", "mid")], mid.public, [("2.5.4.3", "top")], root, at=now, ca=True)
        index = tpmek.NV_CERT["ecc"]
        with mock.patch.dict(tpmek.NV_CERT, {"ecc": index}, clear=True), \
                mock.patch.object(tpm_roots, "TPM", (base64.b64encode(top).decode(),)):
            self.write(index, b"\xff" * 64)
            self.assertEqual(tpmek.examine(), {"state": "bare"})
            self.write(index, self.endorse("ecc", by=("top", root)))
            got = tpmek.examine()
            self.assertEqual((got["state"], got["maker"]), ("vouched", "top"))
            self.assertEqual(tpmek.examine(at=now + 10 ** 9)["state"], "unknown")       # caducado
            url = "https://trustedservices.intel.com/mid.cer"
            self.write(index, self.endorse("ecc", by=("mid", mid), aia=url))
            self.assertEqual(tpmek.examine()["state"], "unknown")
            got = tpmek.examine(lambda u: {url: middle}[u])                             # con la intermedia que falta
            self.assertEqual((got["state"], got["new"]), ("vouched", [middle]))
            self.assertEqual(tpmek.examine(pool=[middle])["state"], "vouched")          # y otra vez, sin bajarla
            self.assertEqual(tpmek.examine(lambda u: b"<html>")["state"], "unknown")
            other = X.cert([("2.5.4.3", "ek")], X.Key().public, [("2.5.4.3", "top")], root, at=now, eku=("2.23.133.8.1",))
            self.write(index, other)
            self.assertEqual(tpmek.examine()["state"], "foreign")

            def silent(_tpm, _cmd):
                raise OSError("busy")
            with mock.patch.object(T._Tpm, "_raw", silent):
                self.assertEqual(tpmek.examine()["state"], "busy")
        with mock.patch.object(T, "by_program", lambda: True):
            self.assertEqual(tpmek.examine(), {"state": "program"})
        with mock.patch.object(T, "available", lambda: False):
            self.assertEqual(tpmek.examine(), {"state": "none"})


class NothingIsLeftRunning(unittest.TestCase):
    def test_what_a_test_launches_ends_with_it(self):
        """El programa que simula el TPM termina al cerrarlo, y también si a la prueba la matan sin limpiar."""
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            fake, pid = os.path.join(d, "tpm"), os.path.join(d, "pid")
            with open(fake, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(f"#!/bin/sh\necho $$ > {pid}.new; mv {pid}.new {pid}\nexec sleep 300\n")
            os.chmod(fake, 0o700)

            def started():
                for _ in range(2000):
                    if os.path.exists(pid):
                        with open(pid, encoding="utf-8") as fh:
                            n = int(fh.read())
                        os.unlink(pid)
                        return n
                    time.sleep(0.01)
                self.fail("did not start")

            def ended(n):
                for _ in range(2000):
                    try:
                        os.kill(n, 0)
                    except ProcessLookupError:
                        return True
                    time.sleep(0.01)
                return False
            with mock.patch.object(_swtpm, "SWTPM", fake):
                p = _swtpm.launch(["x"])
                n = started()
                _swtpm.finish(p)
                self.assertTrue(ended(n))
                code = ("import sys, time; import _swtpm; _swtpm.SWTPM = sys.argv[1]; _swtpm.launch(['x']); "
                        "time.sleep(300)")
                here = os.path.dirname(os.path.abspath(__file__))
                env = dict(os.environ, PYTHONPATH=os.pathsep.join([here, os.path.join(here, "..", "src")]))
                q = subprocess.Popen([sys.executable, "-c", code, fake], env=env)
                n = started()
                q.kill()
                q.wait(20)
                self.assertTrue(ended(n))


if __name__ == "__main__":
    unittest.main()

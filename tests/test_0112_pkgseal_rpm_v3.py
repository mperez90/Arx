"""0.1.2 · pkgtofu (lab de Rocky 9): las cabeceras de rpm firmadas en v3. pkgs.k8s.io firma así (RSA, firma v3: «only
v4 and v6 signatures»), rpm las acepta, y con la llave aceptada el kubelet de su paquete seguía sin contar en EL.
arx.openpgp las comprueba solo cuando se le pide (las cabeceras de rpm); un índice de apt sigue sin admitirlas.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import openpgp  # noqa: E402
from arx.modules import rpmtrust  # noqa: E402

# una llave RSA de 2048 bits de PRUEBA (primos fijos, hechos para esto)
P = int(
    "eab71cab529b97728b9d3f47844497a462e1faa4491b8f6edc59bb7f84fe09a34e1c2f72f9e1167a3da14a118a55fc2e"
    "5b4e6012868befb0d3bdc69856c1294de2a1bcfd6f20ab1fdbe3ef75172059b20e8eac3e8620e74d0d7e541ae6d9c9c4"
    "5b33a9c69782277f86e1ccc098d5a3e6faa34cd45a0322d948b70083ee09f973", 16)
Q = int(
    "e251be8c2110d5893f8e2df7406da8816b0f4c495ab94f28107a6872d99a48fbd48f803b51c0d0d96144c509181cec19"
    "acece21a0b56fc255d2af83e717297fb824def4f99bda280feec33f232d4ec70919c7d41fc4f5695b511f1421c038213"
    "23af56cd05cdc4ad80094c2de69c4becdb85c6778bacb3fce46447f2b048145d", 16)
N, E = P * Q, 65537
D = pow(E, -1, (P - 1) * (Q - 1))
INFO = bytes.fromhex("3031300d060960864801650304020105000420")   # DigestInfo de SHA-256


def _pkt(tag, body):
    n = len(body)
    hdr = bytes([0xC0 | tag, n]) if n < 192 else bytes([0xC0 | tag, ((n - 192) >> 8) + 192, (n - 192) & 0xFF])
    return hdr + body


def _mpi(v):
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    return struct.pack(">H", v.bit_length()) + raw


def _sign(digest):
    k = (N.bit_length() + 7) // 8
    t = INFO + digest
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), D, N)


class KeyRSA:
    def __init__(self, created=1_600_000_000):
        self.created = created
        self.body = b"\x04" + struct.pack(">I", created) + b"\x01" + _mpi(N) + _mpi(E)
        self.fpr = hashlib.sha1(b"\x99" + struct.pack(">H", len(self.body)) + self.body).hexdigest().upper()

    def keyring(self):
        uid = b"Arx rsa test <r@test.invalid>"
        hashed = (bytes([5, 2]) + struct.pack(">I", self.created) + bytes([22, 33, 4]) + bytes.fromhex(self.fpr)
                  + bytes([2, 27, 3]))
        head = bytes([4, 0x13, 1, 8]) + struct.pack(">H", len(hashed)) + hashed
        blob = b"\x99" + struct.pack(">H", len(self.body)) + self.body + b"\xb4" + struct.pack(">I", len(uid)) + uid
        digest = hashlib.sha256(blob + head + b"\x04\xff" + struct.pack(">I", len(head))).digest()
        sig = head + struct.pack(">H", 0) + digest[:2] + _mpi(_sign(digest))
        return _pkt(6, self.body) + _pkt(13, uid) + _pkt(2, sig)

    def v3(self, data, created=1_700_000_000, stype=0, halgo=8, hashed_len=5):
        digest = hashlib.new({8: "sha256", 2: "sha1"}[halgo], data + bytes([stype]) + struct.pack(">I", created)).digest()
        s = _sign(hashlib.sha256(data + bytes([stype]) + struct.pack(">I", created)).digest())
        body = (bytes([3, hashed_len, stype]) + struct.pack(">I", created) + bytes.fromhex(self.fpr[-16:])
                + bytes([1, halgo]) + digest[:2] + _mpi(s))
        return _pkt(2, body)


class V3HeaderSignatures(unittest.TestCase):
    def setUp(self):
        self.key = KeyRSA()
        self.certs = openpgp.read_keyring(self.key.keyring())
        self.assertEqual([c.fpr for c in self.certs], [self.key.fpr])
        self.data = b"la region firmada de una cabecera de rpm"

    def test_a_v3_rsa_signature_verifies_only_when_asked(self):
        sig = self.key.v3(self.data)
        got = openpgp.verify_bytes(sig, self.data, self.certs, v3=True)
        self.assertEqual(got.primary, self.key.fpr)
        self.assertIsNone(openpgp.verify_bytes(sig, self.data, self.certs))          # un índice de apt: no

    def test_what_does_not_verify(self):
        sig = self.key.v3(self.data)
        self.assertIsNone(openpgp.verify_bytes(sig, self.data + b"x", self.certs, v3=True))   # otros datos
        self.assertIsNone(openpgp.verify_bytes(self.key.v3(self.data, halgo=2), self.data, self.certs, v3=True))
        self.assertIsNone(openpgp.verify_bytes(self.key.v3(self.data, hashed_len=7), self.data, self.certs, v3=True))
        self.assertIsNone(openpgp.verify_bytes(self.key.v3(self.data, created=1_500_000_000), self.data,
                                               self.certs, v3=True))              # antes de que existiera la llave
        self.assertIsNone(openpgp.verify_bytes(sig, self.data, [], v3=True))

    def test_the_header_of_rpm(self):
        """rpmtrust.header_verified: la cabecera instalada, con su firma v3, contra las llaves fijadas."""
        region = self.data
        h = SimpleNamespace(signed_region=lambda: region, header_signatures=lambda: [self.key.v3(region)],
                            str=lambda tag: None)
        rpmtrust._verified_cache.clear()
        got = rpmtrust.header_verified(h, self.certs)
        self.assertEqual(got.primary, self.key.fpr)
        rpmtrust._verified_cache.clear()
        with mock.patch.object(rpmtrust, "repo_certs", lambda: []):
            self.assertIsNone(rpmtrust.header_verified(h))


if __name__ == "__main__":
    unittest.main()

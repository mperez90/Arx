"""Llaves y firmas OpenPGP Ed25519 de PRUEBA, hechas en Python (0.1.2 · lim-confianza).

Solo para fabricar repositorios apt de prueba sin gpg. Que arx.openpgp verifica bien firmas de verdad lo prueban los
vectores de gpg (tests/vectors/openpgp); esto solo genera entradas para probar la cadena de confianza encima.
"""
from __future__ import annotations

import base64
import hashlib
import struct

from arx import ed25519, openpgp

OID = bytes.fromhex("2b06010401da470f01")


def _pkt(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 192:
        hdr = bytes([0xC0 | tag, n])
    elif n < 8384:
        n2 = n - 192
        hdr = bytes([0xC0 | tag, (n2 >> 8) + 192, n2 & 0xFF])
    else:
        hdr = bytes([0xC0 | tag, 255]) + struct.pack(">I", n)
    return hdr + body


def _mpi_bytes(raw: bytes) -> bytes:
    v = int.from_bytes(raw, "big")
    return struct.pack(">H", v.bit_length()) + raw.lstrip(b"\x00")


def _sub(t: int, data: bytes) -> bytes:
    return bytes([len(data) + 1, t]) + data


class Key:
    def __init__(self, seed: bytes, uid: str = "Arx test <t@test.invalid>", created: int = 1_700_000_000):
        self.seed = seed
        self.pub = ed25519.public_key(seed)
        self.created = created
        self.body = (b"\x04" + struct.pack(">I", created) + bytes([22, len(OID)]) + OID
                     + _mpi_bytes(b"\x40" + self.pub))
        self.fpr = hashlib.sha1(b"\x99" + struct.pack(">H", len(self.body)) + self.body).hexdigest().upper()
        self.uid = uid.encode()

    def _sig(self, stype: int, data: bytes, created: int, extra_hashed: bytes = b"") -> bytes:
        hashed = _sub(2, struct.pack(">I", created)) + _sub(33, b"\x04" + bytes.fromhex(self.fpr)) + extra_hashed
        head = bytes([4, stype, 22, 8]) + struct.pack(">H", len(hashed)) + hashed
        digest = hashlib.sha256(data + head + b"\x04\xff" + struct.pack(">I", len(head))).digest()
        sig = ed25519.sign(self.seed, digest)
        unhashed = _sub(16, bytes.fromhex(self.fpr[-16:]))
        return _pkt(2, head + struct.pack(">H", len(unhashed)) + unhashed + digest[:2]
                    + _mpi_bytes(sig[:32]) + _mpi_bytes(sig[32:]))

    def keyring(self) -> bytes:
        blob = b"\x99" + struct.pack(">H", len(self.body)) + self.body
        uidb = b"\xb4" + struct.pack(">I", len(self.uid)) + self.uid
        selfsig = self._sig(0x13, blob + uidb, self.created, _sub(27, b"\x03"))
        return _pkt(6, self.body) + _pkt(13, self.uid) + selfsig

    def detached(self, data: bytes, created: int = 1_750_000_000) -> bytes:
        return self._sig(0x00, data, created)

    def clearsign(self, text: str, created: int = 1_750_000_000) -> bytes:
        sig = self._sig(0x01, openpgp.canonical_text(text), created)
        b64 = base64.b64encode(sig).decode()
        crc = base64.b64encode(openpgp._crc24(sig).to_bytes(3, "big")).decode()
        lines = []
        for ln in text.split("\n"):
            lines.append("- " + ln if ln.startswith("-") else ln)
        return ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + "\n".join(lines) + "\n"
                "-----BEGIN PGP SIGNATURE-----\n\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
                + "\n=" + crc + "\n-----END PGP SIGNATURE-----\n").encode()


class KeyV6:
    """Una llave v6 Ed25519 (RFC 9580) de PRUEBA: firma directa de llave (0x1F) y firmas separadas, con sal. Que el
    verificador es correcto lo prueban los vectores de la propia RFC (tests/vectors/openpgp/rfc9580-*)."""

    def __init__(self, seed: bytes, created: int = 1_700_000_000):
        self.seed = seed
        self.pub = ed25519.public_key(seed)
        self.created = created
        self.body = b"\x06" + struct.pack(">I", created) + bytes([27]) + struct.pack(">I", 32) + self.pub
        self.fpr = hashlib.sha256(b"\x9b" + struct.pack(">I", len(self.body)) + self.body).hexdigest().upper()

    def _sig(self, stype: int, data: bytes, created: int, extra_hashed: bytes = b"", salt: bytes = b"\x11" * 16) -> bytes:
        hashed = _sub(2, struct.pack(">I", created)) + _sub(33, b"\x06" + bytes.fromhex(self.fpr)) + extra_hashed
        head = bytes([6, stype, 27, 8]) + struct.pack(">I", len(hashed)) + hashed
        digest = hashlib.sha256(salt + data + head + b"\x06\xff" + struct.pack(">I", len(head))).digest()
        sig = ed25519.sign(self.seed, digest)
        return _pkt(2, head + struct.pack(">I", 0) + digest[:2] + bytes([len(salt)]) + salt + sig)

    def keyring(self) -> bytes:
        blob = b"\x9b" + struct.pack(">I", len(self.body)) + self.body
        return _pkt(6, self.body) + self._sig(0x1F, blob, self.created, _sub(27, b"\x03"))

    def detached(self, data: bytes, created: int = 1_750_000_000) -> bytes:
        return self._sig(0x00, data, created)

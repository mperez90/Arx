"""Certificados X.509 y sobres CMS de prueba, hechos al vuelo con llaves de prueba (ninguna se guarda): lo justo para
que las pruebas de attest_x509, cloudid y tpmek tengan sus propias raíces."""
from __future__ import annotations

import hashlib
import secrets
import time

from arx import attest, blindsig, x509min

P256 = x509min.CURVES["1.2.840.10045.3.1.7"]


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + body


def num(v: int) -> bytes:
    return tlv(2, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def oid(text: str) -> bytes:
    a, b, *rest = (int(x) for x in text.split("."))
    out = bytearray()
    for v in (40 * a + b, *rest):
        part = [v & 0x7F]
        while v := v >> 7:
            part.append(0x80 | v & 0x7F)
        out += bytes(reversed(part))
    return tlv(6, bytes(out))


def stamp(at: int) -> bytes:
    return tlv(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime(at)).encode())


def name(parts) -> bytes:
    return tlv(0x30, *(tlv(0x31, tlv(0x30, oid(o), tlv(12, v.encode()))) for o, v in parts))


class Key:
    """Una llave RSA 2048 o P-256 que firma como lo haría una autoridad de certificación."""

    def __init__(self, kind: str = "ec"):
        self.kind = kind
        if kind == "rsa":
            self.k = blindsig.generate(2048)
            self.alg = tlv(0x30, oid("1.2.840.113549.1.1.11"), tlv(5))
            self.sig_oid = "1.2.840.113549.1.1.11"
            self.public = ("rsa", self.k["n"], self.k["e"])
        else:
            self.d = secrets.randbelow(P256.n - 1) + 1
            self.alg = tlv(0x30, oid("1.2.840.10045.4.3.2"))
            self.sig_oid = "1.2.840.10045.4.3.2"
            self.public = ("ec", P256, P256.mul2(self.d, 0, P256.g))

    def sign(self, message: bytes, digest: str = "sha256") -> bytes:
        h = hashlib.new(digest, message).digest()
        if self.kind == "rsa":
            size = (self.k["n"].bit_length() + 7) // 8
            t = attest._DIGESTINFO[digest] + h
            em = b"\0\x01" + b"\xff" * (size - len(t) - 3) + b"\0" + t
            return pow(int.from_bytes(em, "big"), self.k["d"], self.k["n"]).to_bytes(size, "big")
        while True:
            k = secrets.randbelow(P256.n - 1) + 1
            r = P256.mul2(k, 0, P256.g)[0] % P256.n
            s = pow(k, -1, P256.n) * (int.from_bytes(h, "big") + r * self.d) % P256.n
            if r and s:
                return tlv(0x30, num(r), num(s))

    def pkcs1(self) -> bytes:
        k = self.k
        return tlv(0x30, num(0), num(k["n"]), num(k["e"]), num(k["d"]), num(k["p"]), num(k["q"]),
                   num(k["d"] % (k["p"] - 1)), num(k["d"] % (k["q"] - 1)), num(pow(k["q"], -1, k["p"])))


def spki(public: tuple) -> bytes:
    if public[0] == "rsa":
        return tlv(0x30, tlv(0x30, oid("1.2.840.113549.1.1.1"), tlv(5)), tlv(3, b"\0", tlv(0x30, num(public[1]), num(public[2]))))
    x, y = (v.to_bytes(32, "big") for v in public[2])
    return tlv(0x30, tlv(0x30, oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")), tlv(3, b"\0\x04", x, y))


def ext(o: str, value: bytes, critical: bool = False) -> bytes:
    return tlv(0x30, oid(o), tlv(1, b"\xff") if critical else b"", tlv(4, value))


def cert(subject, public: tuple, issuer, signer: Key, *, at: int, days: int = 30, ca: bool = False, eku=(), dns=(),
         aia: str | None = None, extra: tuple = (), serial: int | None = None) -> bytes:
    """`subject` e `issuer`: [(oid, texto)]. Un DER."""
    exts = [ext("2.5.29.19", tlv(0x30, tlv(1, b"\xff") if ca else b""), True)]
    if ca:
        exts.append(ext("2.5.29.15", tlv(3, b"\x01\x06"), True))
    if eku:
        exts.append(ext("2.5.29.37", tlv(0x30, *(oid(o) for o in eku))))
    if dns:
        exts.append(ext("2.5.29.17", tlv(0x30, *(tlv(0x82, d.encode()) for d in dns))))
    if aia:
        exts.append(ext("1.3.6.1.5.5.7.1.1", tlv(0x30, tlv(0x30, oid("1.3.6.1.5.5.7.48.2"), tlv(0x86, aia.encode())))))
    tbs = tlv(0x30, tlv(0xA0, num(2)), num(serial or secrets.randbits(100) + 1), signer.alg, name(issuer),
              tlv(0x30, stamp(at - 86400), stamp(at + days * 86400)), name(subject), spki(public),
              tlv(0xA3, tlv(0x30, *exts, *extra)))
    return tlv(0x30, tbs, signer.alg, tlv(3, b"\0", signer.sign(tbs)))


def cms(content: bytes, leaf: bytes, key: Key, certs=(), *, attached: bool = True, attrs: bool = True,
        digest: str = "sha256") -> bytes:
    """Un SignedData (PKCS#7) de `content` firmado por `leaf`."""
    hashes = {"sha256": "2.16.840.1.101.3.4.2.1", "sha1": "1.3.14.3.2.26"}
    alg = tlv(0x30, oid(hashes[digest]), tlv(5))
    c = x509min.Cert(leaf)
    signed, said = content, b""
    if attrs:
        body = tlv(0x30, oid("1.2.840.113549.1.9.3"), tlv(0x31, oid("1.2.840.113549.1.7.1"))) + \
            tlv(0x30, oid("1.2.840.113549.1.9.4"), tlv(0x31, tlv(4, hashlib.new(digest, content).digest())))
        signed, said = tlv(0x31, body), tlv(0xA0, body)
    info = tlv(0x30, num(1), tlv(0x30, c.issuer_raw, num(c.serial)), alg, said,
               tlv(0x30, oid("1.2.840.113549.1.1.1"), tlv(5)) if key.kind == "rsa" else key.alg,
               tlv(4, key.sign(signed, digest)))
    data = tlv(0x30, num(1), tlv(0x31, alg),
               tlv(0x30, oid("1.2.840.113549.1.7.1"), tlv(0xA0, tlv(4, content)) if attached else b""),
               tlv(0xA0, leaf, *certs), tlv(0x31, info))
    return tlv(0x30, oid("1.2.840.113549.1.7.2"), tlv(0xA0, data))


def pem(der: bytes, kind: str = "CERTIFICATE") -> str:
    import base64
    text = base64.b64encode(der).decode()
    return f"-----BEGIN {kind}-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64)) + \
        f"\n-----END {kind}-----\n"

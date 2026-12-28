"""Arx · x509min: lo justo de X.509 (RFC 5280) y CMS (RFC 5652) para juzgar la identidad que firma un proveedor de
nube o el fabricante de un TPM, solo con la biblioteca estándar (0.1.3, B68).

  · Un certificado: fechas, sujeto, nombres DNS, si es una autoridad y con qué longitud de camino, para qué se puede
    usar la llave, dónde está el certificado de quien lo firmó (AIA) y su llave (RSA o de curva).
  · Una cadena hasta una raíz FIJADA (nunca una que venga en la prueba): cada firma, cada fecha y cada autoridad.
  · Un SignedData: la firma de un contenido, con atributos firmados o sin ellos.

Una extensión crítica que aquí no se entiende hace que el certificado no valga (RFC 5280, 4.2). SHA-1 y MD5 no valen.
Lo que no se sabe leer lanza `DerError`; lo que se lee y no cuadra devuelve False: quien llama los distingue.
"""
from __future__ import annotations

import calendar
import hashlib
import hmac
import re
import time

from arx.attest import DerError, _children, _rsa_verify, _tlv

MAX_DER = 16 * 1024


def _oid(data: bytes) -> str:
    if not data:
        raise DerError("oid")
    out, v = [], 0
    for b in data:
        v = v << 7 | b & 0x7F
        if not b & 0x80:
            out.append(v)
            v = 0
    first = min(out[0] // 40, 2)
    return ".".join(str(x) for x in (first, out[0] - 40 * first, *out[1:]))


HASHES = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
RSA_SIGS = {"1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512"}
EC_SIGS = {"1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512"}
# como resumen de un SignerInfo: también con el nombre de la firma entera (así los escribe el IMDS de Azure). SHA-1 solo
# si quien llama lo admite a propósito (`sha1`), nunca en un certificado
DIGESTS = {**HASHES, **RSA_SIGS, "1.3.14.3.2.26": "sha1"}
RSA_KEYS = ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.7")          # rsaEncryption y, en algún TPM, rsaesOaep
EC_KEY = "1.2.840.10045.2.1"


# ── curvas (y² = x³ − 3x + b) ────────────────────────────────────────────────
class Curve:
    def __init__(self, bits: int, p: int, b: int, n: int, gx: int, gy: int):
        self.bits, self.p, self.b, self.n, self.g = bits, p, b, n, (gx, gy)
        self.size = (p.bit_length() + 7) // 8

    def on(self, x: int, y: int) -> bool:
        p = self.p
        return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x - 3 * x + self.b)) % p == 0

    def double(self, pt):
        x, y, z = pt
        p = self.p
        if not z or not y:
            return 0, 1, 0
        d, g = z * z % p, y * y % p
        b = x * g % p
        a = 3 * (x - d) * (x + d) % p
        x3 = (a * a - 8 * b) % p
        return x3, (a * (4 * b - x3) - 8 * g * g) % p, 2 * y * z % p

    def add(self, s, t):
        if not s[2]:
            return t
        if not t[2]:
            return s
        p = self.p
        z1, z2 = s[2] * s[2] % p, t[2] * t[2] % p
        u1, u2 = s[0] * z2 % p, t[0] * z1 % p
        s1, s2 = s[1] * t[2] * z2 % p, t[1] * s[2] * z1 % p
        h, r = (u2 - u1) % p, (s2 - s1) % p
        if not h:
            return self.double(s) if not r else (0, 1, 0)
        hh = h * h % p
        hhh, v = h * hh % p, u1 * hh % p
        x3 = (r * r - hhh - 2 * v) % p
        return x3, (r * (v - x3) - s1 * hhh) % p, h * s[2] * t[2] % p

    def mul2(self, u1: int, u2: int, q: tuple[int, int]) -> tuple[int, int] | None:
        """u1·G + u2·Q en coordenadas afines; None en el infinito. No es de tiempo constante: solo con lo público."""
        g, qj = (*self.g, 1), (*q, 1)
        gq, out = self.add(g, qj), (0, 1, 0)
        for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
            out = self.double(out)
            k = (u1 >> i & 1) | (u2 >> i & 1) << 1
            if k:
                out = self.add(out, (g, qj, gq)[k - 1])
        if not out[2]:
            return None
        zi = pow(out[2], -1, self.p)
        return out[0] * zi * zi % self.p, out[1] * zi * zi * zi % self.p


CURVES = {
    "1.2.840.10045.3.1.7": Curve(
        256, 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    "1.3.132.0.34": Curve(
        384, 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
    "1.3.132.0.35": Curve(
        521, 2 ** 521 - 1,
        int("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109"
            "E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00", 16),
        int("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16),
        int("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3D"
            "BAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66", 16),
        int("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E66"
            "2C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650", 16)),
}


def ecdsa_verify(curve: Curve, q: tuple[int, int], digest: bytes, sig: bytes) -> bool:
    try:
        tag, vs, ve = _tlv(sig, 0)
        nums = _children(sig, vs, ve)
        if tag != 0x30 or ve != len(sig) or [t[0] for t in nums] != [2, 2]:
            return False
        r, s = (int.from_bytes(sig[t[2]:t[3]], "big", signed=True) for t in nums)
    except DerError:
        return False
    if not (0 < r < curve.n and 0 < s < curve.n):
        return False
    z = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - curve.n.bit_length())
    w = pow(s, -1, curve.n)
    pt = curve.mul2(z * w % curve.n, r * w % curve.n, q)
    return pt is not None and pt[0] % curve.n == r


def verify(key: tuple, sig_oid: str, message: bytes, signature: bytes, digest: str | None = None) -> bool:
    """La firma de `message`. `digest`: el resumen que nombra aparte un SignerInfo cuando su algoritmo no lo dice."""
    if key[0] == "rsa":
        name = RSA_SIGS.get(sig_oid) or (digest if sig_oid == RSA_KEYS[0] else None)
        if name is None:
            raise DerError("signature algorithm")
        # e = 65537 y 2048 bits: lo que usan los proveedores y los fabricantes; un exponente pequeño no aporta nada
        return key[2] == 65537 and key[1].bit_length() >= 2048 and _rsa_verify(key[1], key[2], message, signature, name)
    name = EC_SIGS.get(sig_oid) or (digest if sig_oid == EC_KEY else None)
    if name is None:
        raise DerError("signature algorithm")
    return ecdsa_verify(key[1], key[2], hashlib.new(name, message).digest(), signature)


# ── un certificado ───────────────────────────────────────────────────────────
def _seq(data: bytes, start: int, tag: int = 0x30) -> list:
    t, vs, ve = _tlv(data, start)
    if t != tag:
        raise DerError("tag")
    return _children(data, vs, ve)


def _alg(data: bytes, start: int) -> tuple[str, bytes]:
    kids = _seq(data, start)
    if not kids or kids[0][0] != 0x06:
        raise DerError("algorithm")
    return _oid(data[kids[0][2]:kids[0][3]]), data[kids[1][1]:kids[1][3]] if len(kids) > 1 else b""


def _bits(data: bytes, vs: int, ve: int) -> bytes:
    if ve <= vs or data[vs] != 0:
        raise DerError("bitstring")
    return data[vs + 1:ve]


def _time(tag: int, raw: bytes) -> int:
    s = raw.decode("ascii", "replace")
    if tag == 0x17 and re.fullmatch(r"\d{12}Z", s):
        s = ("20" if int(s[:2]) < 50 else "19") + s
    elif tag != 0x18 or not re.fullmatch(r"\d{14}Z", s):
        raise DerError("time")
    try:
        return calendar.timegm(time.strptime(s, "%Y%m%d%H%M%SZ"))
    except ValueError as e:
        raise DerError("time") from e


def spki(data: bytes, start: int) -> tuple:
    """("rsa", n, e) o ("ec", curva, (x, y))."""
    kids = _seq(data, start)
    if len(kids) != 2 or kids[1][0] != 0x03:
        raise DerError("spki")
    oid, params = _alg(data, kids[0][1])
    raw = _bits(data, kids[1][2], kids[1][3])
    if oid in RSA_KEYS:
        nums = _seq(raw, 0)
        if [t[0] for t in nums] != [2, 2]:
            raise DerError("rsa key")
        return "rsa", *(int.from_bytes(raw[t[2]:t[3]], "big") for t in nums)
    if oid != EC_KEY or params[:1] != b"\x06":
        raise DerError("key algorithm")
    curve = CURVES.get(_oid(params[2:]))
    if curve is None:
        raise DerError("curve")
    if len(raw) != 1 + 2 * curve.size or raw[0] != 4:
        raise DerError("point")
    x, y = int.from_bytes(raw[1:1 + curve.size], "big"), int.from_bytes(raw[1 + curve.size:], "big")
    if not curve.on(x, y):
        raise DerError("point")
    return "ec", curve, (x, y)


def _name(der: bytes) -> list[tuple[str, str]]:
    out = []
    for rdn in _seq(der, 0):
        for atv in _children(der, rdn[2], rdn[3]):
            oid, value = _children(der, atv[2], atv[3])
            enc = "utf-16-be" if value[0] == 0x1E else "utf-8"
            out.append((_oid(der[oid[2]:oid[3]]), der[value[2]:value[3]].decode(enc, "replace")))
    return out


class Cert:
    """Un certificado X.509 ya leído. `subject`: [(oid, texto)]; `ca`: None si no es una autoridad, o su longitud de
    camino (-1 sin tope); `usage`: los bits de keyUsage (el primero, el más alto) o None; `eku`: conjunto o None."""

    def __init__(self, der: bytes):
        if not isinstance(der, bytes) or not 0 < len(der) <= MAX_DER:
            raise DerError("size")
        self.der = der
        try:
            self._parse(der)
        except DerError:
            raise
        except (IndexError, ValueError, OverflowError) as e:
            raise DerError("certificate") from e

    def _parse(self, der: bytes) -> None:
        top = _seq(der, 0)
        if len(top) != 3 or top[2][0] != 0x03 or _tlv(der, 0)[2] != len(der):
            raise DerError("certificate")
        self.tbs = der[top[0][1]:top[0][3]]
        self.sig_oid = _alg(der, top[1][1])[0]
        self.sig = _bits(der, top[2][2], top[2][3])
        f = _seq(der, top[0][1])
        i = 1 if f[0][0] == 0xA0 else 0
        self.serial = int.from_bytes(der[f[i][2]:f[i][3]], "big")
        if _alg(der, f[i + 1][1])[0] != self.sig_oid:
            raise DerError("algorithm mismatch")
        self.issuer_raw = der[f[i + 2][1]:f[i + 2][3]]
        dates = _seq(der, f[i + 3][1])
        self.not_before, self.not_after = (_time(t[0], der[t[2]:t[3]]) for t in dates)
        self.subject_raw = der[f[i + 4][1]:f[i + 4][3]]
        self.subject = _name(self.subject_raw)
        self.key = spki(der, f[i + 5][1])
        self.dns: list[str] = []
        self.ca: int | None = None
        self.usage: int | None = None
        self.eku: set[str] | None = None
        self.issuer_urls: list[str] = []
        self.unknown_critical: list[str] = []
        for t in f[i + 6:]:
            if t[0] == 0xA3:
                for ext in _seq(der, t[2]):
                    self._extension(der, ext)

    def _extension(self, der: bytes, ext) -> None:
        kids = _children(der, ext[2], ext[3])
        oid = _oid(der[kids[0][2]:kids[0][3]])
        critical = kids[1][0] == 0x01 and der[kids[1][2]] != 0
        if kids[-1][0] != 0x04:
            raise DerError("extension")
        v = der[kids[-1][2]:kids[-1][3]]
        if oid == "2.5.29.19":                                              # basicConstraints
            parts = _seq(v, 0)
            if parts and parts[0][0] == 0x01 and v[parts[0][2]]:
                self.ca = int.from_bytes(v[parts[1][2]:parts[1][3]], "big") if len(parts) > 1 else -1
        elif oid == "2.5.29.15":                                            # keyUsage
            tag, vs, ve = _tlv(v, 0)
            if tag != 0x03 or ve - vs < 2:
                raise DerError("key usage")
            self.usage = v[vs + 1]
        elif oid == "2.5.29.37":                                            # extKeyUsage
            self.eku = {_oid(v[t[2]:t[3]]) for t in _seq(v, 0)}
        elif oid == "2.5.29.17":                                            # subjectAltName
            # el sujeto de un TPM va como directoryName: es quien lo fabricó, no hace falta para juzgarlo
            self.dns = [v[t[2]:t[3]].decode("ascii", "replace").lower() for t in _seq(v, 0) if t[0] == 0x82]
        elif oid == "1.3.6.1.5.5.7.1.1":                                    # authorityInfoAccess
            for t in _seq(v, 0):
                method, loc = _children(v, t[2], t[3])
                if _oid(v[method[2]:method[3]]) == "1.3.6.1.5.5.7.48.2" and loc[0] == 0x86:
                    self.issuer_urls.append(v[loc[2]:loc[3]].decode("ascii", "replace"))
        elif critical and oid != "2.5.29.32":                               # las políticas no cambian el juicio
            self.unknown_critical.append(oid)

    def signed_by(self, issuer: "Cert") -> bool:
        return self.issuer_raw == issuer.subject_raw and verify(issuer.key, self.sig_oid, self.tbs, self.sig)

    def valid_at(self, at: int, skew: int = 300) -> bool:
        return self.not_before - skew <= at <= self.not_after + skew

    @property
    def issuer_name(self) -> str:
        """Quién dice que lo firmó: su organización o, si no la pone, su nombre."""
        names = dict(reversed(_name(self.issuer_raw)))
        return names.get("2.5.4.10") or names.get("2.5.4.3") or ""

    def attributes(self, oid: str) -> list[str]:
        return [v for o, v in self.subject if o == oid]

    @property
    def common_name(self) -> str:
        return (self.attributes("2.5.4.3") or [""])[-1]


def load(ders) -> list[Cert]:
    """Los que se pueden leer de una lista de DER."""
    out = []
    for der in ders or ():
        try:
            out.append(Cert(der))
        except DerError:
            continue
    return out


MAX_DEPTH = 6      # autoridades intermedias: la cadena de un TPM dentro del propio procesador lleva cuatro o cinco


def chain(leaf: Cert, pool: list[Cert], roots: list[Cert], at: int) -> tuple[str, Cert]:
    """("ok", raíz) si `leaf` llega a una raíz fijada pasando por `pool`; ("issuer", certificado) si falta el de quien
    firmó `certificado` (hay que buscarlo en su AIA); ("bad", certificado) si lo que hay no vale: caducado, sin
    permiso para firmar o con una extensión crítica que no se entiende. Un certificado puede tener varios emisores
    con el mismo nombre (firmas cruzadas): se prueban todos. La raíz vale por estar fijada, no por su propia firma."""
    def walk(cert: Cert, below: int) -> tuple[str, Cert]:
        if cert.unknown_critical or not cert.valid_at(at):
            return "bad", cert
        for root in roots:
            if root.der == cert.der:
                return "ok", root
            if cert.issuer_raw == root.subject_raw and root.valid_at(at) and cert.signed_by(root):
                return "ok", root
        if below >= MAX_DEPTH:
            return "bad", cert
        best = ("issuer", cert)
        for ca in pool:
            if ca.der == cert.der or cert.issuer_raw != ca.subject_raw or ca.ca is None \
                    or (ca.ca >= 0 and below > ca.ca) or (ca.usage is not None and not ca.usage & 0x04) \
                    or not cert.signed_by(ca):
                continue
            got = walk(ca, below + 1)
            if got[0] == "ok":
                return got
            best = got if got[0] == "issuer" or best[1] is cert else best
        return best
    return walk(leaf, 0)


# ── CMS SignedData ───────────────────────────────────────────────────────────
class SignedData:
    """`content`: lo que lleva dentro, o None si va aparte. `certs`: los DER de los certificados que trae."""

    def __init__(self, der: bytes):
        if not isinstance(der, bytes) or not 0 < len(der) <= MAX_DER:
            raise DerError("size")
        try:
            self._parse(der)
        except (IndexError, ValueError) as e:
            raise e if isinstance(e, DerError) else DerError("cms") from e

    def _parse(self, der: bytes) -> None:
        outer = _seq(der, 0)
        if _oid(der[outer[0][2]:outer[0][3]]) != "1.2.840.113549.1.7.2":
            raise DerError("not signed data")
        f = _seq(der, outer[1][2])
        encap = _children(der, f[2][2], f[2][3])
        self.content_type = _oid(der[encap[0][2]:encap[0][3]])
        self.content = None
        if len(encap) > 1:
            tag, vs, ve = _tlv(der, encap[1][2])
            if tag == 0x24:                                                 # OCTET STRING en trozos
                self.content = b"".join(der[t[2]:t[3]] for t in _children(der, vs, ve))
            elif tag == 0x04:
                self.content = der[vs:ve]
            else:
                raise DerError("content")
        self.certs = [der[t[1]:t[3]] for g in f[3:-1] if g[0] == 0xA0 for t in _children(der, g[2], g[3])
                      if t[0] == 0x30]
        self.signers = []
        for s in _children(der, f[-1][2], f[-1][3]):
            k = _children(der, s[2], s[3])
            sid = der[k[1][1]:k[1][3]]
            digest = DIGESTS.get(_alg(der, k[2][1])[0])
            attrs = None
            if k[3][0] == 0xA0:
                attrs = {}
                for a in _children(der, k[3][2], k[3][3]):
                    oid, values = _children(der, a[2], a[3])
                    attrs[_oid(der[oid[2]:oid[3]])] = [der[t[2]:t[3]] for t in _children(der, values[2], values[3])]
                # lo que se firma es el SET, no la etiqueta implícita [0] con la que viaja (RFC 5652, 5.4)
                signed = b"\x31" + der[k[3][1] + 1:k[3][3]]
                k = k[:3] + k[4:]
            self.signers.append((sid, digest, attrs, signed if attrs is not None else None, _alg(der, k[3][1])[0],
                                 der[k[4][2]:k[4][3]]))

    def signer(self) -> Cert:
        """El certificado de quien firma, de los que trae (por emisor y número de serie)."""
        for sid, *_ in self.signers[:1]:
            if sid[0] != 0x30:
                raise DerError("signer id")
            issuer, serial = _seq(sid, 0)
            for cert in load(self.certs):
                if cert.issuer_raw == sid[issuer[1]:issuer[3]] \
                        and cert.serial == int.from_bytes(sid[serial[2]:serial[3]], "big"):
                    return cert
        raise DerError("signer certificate")

    def signed_by(self, key: tuple, content: bytes | None = None, sha1: bool = False) -> bool:
        """¿La firma es de `key` sobre el contenido (`content` si va aparte)?"""
        if len(self.signers) != 1:
            raise DerError("signers")
        data = self.content if self.content is not None else content
        if data is None or (content is not None and content != data):
            return False
        _sid, digest, attrs, signed, sig_oid, sig = self.signers[0]
        if digest is None or (digest == "sha1" and not sha1):
            raise DerError("digest algorithm")
        if attrs is None:
            return verify(key, sig_oid, data, sig, digest)
        said = attrs.get("1.2.840.113549.1.9.4") or []
        if len(said) != 1 or not hmac.compare_digest(said[0], hashlib.new(digest, data).digest()):
            return False
        return verify(key, sig_oid, signed, sig, digest)

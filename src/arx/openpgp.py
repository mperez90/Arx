"""Arx · openpgp: comprobar firmas OpenPGP en Python puro (0.1.2 · lim-confianza, L3-1 y L3-4).

Hasta 0.1.1.1 Arx leía la estructura de las llaves (pgpkeys) y dejaba la criptografía a gpgv, sqv, apt, dnf y rpm.
Para juzgar los manifiestos de dpkg, la base de rpm y los llaveros de apt, Arx no se apoya en los binarios ni en los
llaveros del propio sistema: aquí se comprueba en proceso, con la biblioteca estándar, contra las llaves
que Arx fijó (sus huellas, selladas), y nada más:

  · firmas v4 (RFC 4880 §5.2.4, RFC 9580 §5.2.4): RSA PKCS#1 v1.5 (1, 3), EdDSA «legacy» con Ed25519 (22) y Ed25519
    (27, RFC 9580 sobre una llave v4); resúmenes SHA-224/256/384/512. MD5, SHA-1 y RIPEMD-160 no valen (apt los
    rechaza desde 2.x; una colisión elegida de SHA-1 cuesta poco). RSA de menos de 2048 bits tampoco;
  · la cadena de cada llave: la autofirma de identidad (capacidades y caducidad de la primaria), la vinculación de cada
    subclave (0x18) y, para una subclave que firma, su firma cruzada (0x19 incrustada; sin ella cualquiera podría
    adjuntar una subclave ajena y hacerla pasar por suya: lo exigen gpg y sqv). Revocaciones (0x20, 0x28) solo si las
    firma la primaria y la firma vale; «comprometida» (o sin motivo) anula también lo firmado antes, «sustituida» y
    «retirada» solo lo firmado después;
  · el texto firmado en claro (InRelease): estricto como apt desde 2.0 (nada antes del encabezado ni después del
    final), sin guiones de escape y con los finales de línea canónicos (§7.1).

Lo que no se entiende (un subpaquete crítico desconocido, un algoritmo que no está aquí, una llave v5/v6) no se adivina:
la firma no vale (None). Quien llama decide qué hacer con «no se puede probar»: nunca es «firmado».
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import re
import time
from dataclasses import dataclass, field

from arx import ed25519
from arx.textio import textlines

HASHES = {8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224", 12: "sha3_256", 14: "sha3_512"}
# Las llaves compuestas poscuánticas (draft-ietf-openpgp-pqc): algoritmo 30 = ML-DSA-65 + Ed25519, 31 = ML-DSA-87 + Ed448.
# Material de la llave: la pública EdDSA y luego la de ML-DSA; de la firma: la firma EdDSA y luego la de ML-DSA, las dos
# sobre el mismo resumen y las dos tienen que verificar. (llave EdDSA, llave ML-DSA, firma EdDSA, firma ML-DSA)
PQC = {30: ("ML-DSA-65", "ed25519", 32, 1952, 64, 3309), 31: ("ML-DSA-87", "ed448", 57, 2592, 114, 4627)}
_DIGESTINFO = {"sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
               "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
               "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
               "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
               "sha3_256": bytes.fromhex("3031300d060960864801650304020805000420"),   # RFC 9580, tabla 24
               "sha3_512": bytes.fromhex("3051300d060960864801650304020a05000440")}
ED25519_OID = bytes.fromhex("2b06010401da470f01")
RSA_MIN_BITS = 2048
FLAG_CERTIFY, FLAG_SIGN = 0x01, 0x02
REASON_SOFT = (1, 3)        # sustituida, retirada: lo firmado antes de la revocación sigue valiendo
CLOCK_SKEW_S = 300
MAX_INPUT = 64 * 1024 * 1024
# subpaquetes que se entienden; un crítico fuera de esta lista invalida la firma (RFC 4880 §5.2.3.1)
_KNOWN_SUB = {2, 3, 4, 9, 11, 12, 16, 20, 21, 22, 23, 25, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 38, 39}


class Error(ValueError):
    pass


# ── armadura y paquetes ─────────────────────────────────────────────────────
def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def dearmor(text: str, kind: str | None = None) -> bytes:
    """El contenido de un bloque «-----BEGIN PGP <kind>-----» (el primero, o el de ese tipo). Comprueba la suma CRC-24
    si la trae (RFC 9580 la hace opcional)."""
    pat = r"-----BEGIN PGP (%s)-----\r?\n(.*?)-----END PGP \1-----" % (re.escape(kind) if kind else "[A-Z ]+")
    m = re.search(pat, text, re.S)
    if not m:
        raise Error("no armor")
    body = m.group(2)
    head, sep, rest = body.partition("\n\n")
    if not sep:
        head, sep, rest = body.partition("\r\n\r\n")
    data = rest if sep and ":" in head.split("\n", 1)[0] else body
    lines, crc = [], None
    for ln in textlines(data):
        ln = ln.strip()
        if not ln:
            continue
        if ln.startswith("=") and len(ln) == 5:
            crc = ln[1:]
            continue
        lines.append(ln)
    try:
        raw = base64.b64decode("".join(lines), validate=True)
    except (ValueError, TypeError) as e:
        raise Error("bad base64") from e
    if crc is not None:
        try:
            if int.from_bytes(base64.b64decode(crc), "big") != _crc24(raw):
                raise Error("armor checksum")
        except (ValueError, TypeError) as e:
            raise Error("armor checksum") from e
    return raw


def packets(data: bytes):
    """(etiqueta, cuerpo) de cada paquete, formato nuevo y antiguo; sin longitudes parciales (no hay en llaves ni
    firmas sueltas)."""
    i, n = 0, len(data)
    while i < n:
        h = data[i]
        if not h & 0x80:
            raise Error(f"not a packet at byte {i}")
        if h & 0x40:
            tag = h & 0x3F
            if i + 1 >= n:
                raise Error("truncated header")
            o = data[i + 1]
            if o < 192:
                ln, i = o, i + 2
            elif o < 224:
                if i + 2 >= n:
                    raise Error("truncated header")
                ln, i = ((o - 192) << 8) + data[i + 2] + 192, i + 3
            elif o == 255:
                ln, i = int.from_bytes(data[i + 2:i + 6], "big"), i + 6
            else:
                raise Error("partial body length")
        else:
            tag, lt = (h >> 2) & 0x0F, h & 0x03
            if lt == 3:
                raise Error("indeterminate length")
            size = (1, 2, 4)[lt]
            ln, i = int.from_bytes(data[i + 1:i + 1 + size], "big"), i + 1 + size
        if i + ln > n:
            raise Error("truncated packet")
        yield tag, data[i:i + ln]
        i += ln


def _mpi(body: bytes, off: int) -> tuple[int, int]:
    """(valor, siguiente desplazamiento) de un MPI."""
    if off + 2 > len(body):
        raise Error("truncated mpi")
    bits = int.from_bytes(body[off:off + 2], "big")
    nbytes = (bits + 7) // 8
    if off + 2 + nbytes > len(body):
        raise Error("truncated mpi")
    return int.from_bytes(body[off + 2:off + 2 + nbytes], "big"), off + 2 + nbytes


def _subpackets(area: bytes):
    i = 0
    while i < len(area):
        o = area[i]
        if o < 192:
            ln, i = o, i + 1
        elif o < 255:
            if i + 1 >= len(area):
                raise Error("truncated subpacket")
            ln, i = ((o - 192) << 8) + area[i + 1] + 192, i + 2
        else:
            ln, i = int.from_bytes(area[i + 1:i + 5], "big"), i + 5
        if ln < 1 or i + ln > len(area):
            raise Error("bad subpacket")
        yield area[i] & 0x7F, bool(area[i] & 0x80), area[i + 1:i + ln]
        i += ln


# ── llaves públicas ─────────────────────────────────────────────────────────
@dataclass
class PubKey:
    body: bytes
    fpr: str
    algo: int
    created: int
    material: tuple
    version: int = 4

    @property
    def keyid(self) -> str:
        # v4: los 64 bits bajos de la huella (SHA-1); v6 (RFC 9580 §5.5.4.3): los 64 ALTOS de la huella SHA2-256
        return self.fpr[:16] if self.version == 6 else self.fpr[-16:]


def _ed25519_ok(pk: bytes, strict: bool = True) -> bytes:
    """Tercera revisión de L3 (T8): una llave Ed25519 de orden pequeño (o fuera de la curva, o sin codificación
    canónica) no se puede fijar: la llave entera no vale."""
    if strict and not ed25519.valid_public(pk):
        raise Error("weak Ed25519 key")
    return bytes(pk)


def _pqc_ok(ml: str, ed: str, ed_pk: bytes, ml_pk: bytes, strict: bool = True) -> tuple[bytes, bytes]:
    """T8: las dos mitades de una llave compuesta, antes de fijarla: la clásica no es de orden pequeño y la de ML-DSA
    no tiene t1 nulo (con él, cualquiera firma)."""
    from arx import ed448, mldsa
    if not strict:
        return bytes(ed_pk), bytes(ml_pk)
    good_ed = ed448.valid_public(ed_pk) if ed == "ed448" else ed25519.valid_public(ed_pk)
    if not good_ed or not mldsa.valid_public(ml, ml_pk):
        raise Error("weak composite key")
    return bytes(ed_pk), bytes(ml_pk)


def _pubkey(body: bytes, strict: bool = True) -> PubKey:
    """Una llave pública v4 (RFC 4880) o v6 (RFC 9580: huella SHA2-256 sobre 0x9B ‖ longitud de 4 octetos ‖ cuerpo, y la
    longitud del material de la llave delante de él). `strict=False`: solo para la huella (una llave débil se ve, y se
    avisa de ella, pero no se usa)."""
    if not body or body[0] not in (4, 6):
        raise Error("only v4 and v6 keys")
    created, algo = int.from_bytes(body[1:5], "big"), body[5]
    if body[0] == 6:
        if len(body) < 10:
            raise Error("short v6 key")
        mlen = int.from_bytes(body[6:10], "big")
        mat = body[10:10 + mlen]
        if len(mat) != mlen:
            raise Error("truncated v6 key")
        fpr = hashlib.sha256(b"\x9b" + len(body).to_bytes(4, "big") + body).hexdigest().upper()
        if algo in (1, 3):
            n, off = _mpi(mat, 0)
            e, _ = _mpi(mat, off)
            material = ("rsa", n, e)
        elif algo == 27 and mlen == 32:
            material = ("ed25519", _ed25519_ok(mat, strict))
        elif algo in PQC and mlen == PQC[algo][2] + PQC[algo][3]:
            ml, ed, ed_len, _ml_len, _es, _ms = PQC[algo]
            material = ("pqc", ml, ed, *_pqc_ok(ml, ed, mat[:ed_len], mat[ed_len:], strict))
        else:
            material = ("?",)    # Ed25519Legacy no existe en v6; ML-DSA (borrador PQC), aún no
        return PubKey(body, fpr, algo, created, material, 6)
    fpr = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
    if algo in (1, 3):
        n, off = _mpi(body, 6)
        e, _ = _mpi(body, off)
        material = ("rsa", n, e)
    elif algo == 22:
        olen = body[6]
        oid = body[7:7 + olen]
        q, _ = _mpi(body, 7 + olen)
        raw = q.to_bytes((q.bit_length() + 7) // 8, "big")
        ok = oid == ED25519_OID and len(raw) == 33 and raw[0] == 0x40
        material = ("ed25519", _ed25519_ok(raw[1:], strict)) if ok else ("?",)
    elif algo == 27:
        material = ("ed25519", _ed25519_ok(body[6:38], strict)) if len(body) >= 38 else ("?",)
    else:
        material = ("?",)
    return PubKey(body, fpr, algo, created, material)


@dataclass
class Signature:
    body: bytes
    version: int
    type: int
    algo: int
    hash: str | None
    hashed_len: int
    created: int = 0
    expires_after: int | None = None       # de la firma (subpaquete 3)
    key_expires_after: int | None = None   # de la llave (9)
    flags: int | None = None
    reason: int | None = None
    issuer_fpr: str = ""
    issuer_id: str = ""
    embedded: list = field(default_factory=list)
    critical_unknown: bool = False
    left16: bytes = b""
    mpis: tuple = ()
    salt: bytes = b""


SALT_SIZES = {"sha256": 16, "sha384": 24, "sha512": 32, "sha224": 16,   # RFC 9580, tabla 23
              "sha3_256": 16, "sha3_512": 32}


def _parse_v3(body: bytes) -> Signature:
    """Una firma v3 (RFC 4880 §5.2.2), solo RSA: versión, 5 (lo resumido: tipo y hora), tipo, hora, id de quien firma
    (8), algoritmo, resumen, los 16 bits de delante del resumen y el MPI."""
    if len(body) < 21 or body[1] != 5:
        raise Error("bad v3 signature")
    algo, halgo = body[15], body[16]
    if algo not in (1, 3):
        raise Error("v3 signatures: RSA only")
    sig = Signature(body, 3, body[2], algo, HASHES.get(halgo), 0, created=int.from_bytes(body[3:7], "big"),
                    issuer_id=body[7:15].hex().upper(), left16=body[17:19])
    s, _ = _mpi(body, 19)
    sig.mpis = (s,)
    return sig


def parse_signature(body: bytes, v3: bool = False) -> Signature:
    """Una firma v4 (RFC 4880) o v6 (RFC 9580: longitudes de subpaquetes de 4 octetos y una sal antes del material).
    `v3`: también una v3 RSA (las cabeceras de rpm: rpm las acepta, y las firma así, por ejemplo, pkgs.k8s.io)."""
    if body and body[0] == 3 and v3:
        return _parse_v3(body)
    if not body or body[0] not in (4, 6):
        raise Error("only v4 and v6 signatures")
    if len(body) < 6:
        raise Error("short signature")
    stype, algo, halgo = body[1], body[2], body[3]
    w = 4 if body[0] == 6 else 2
    hlen = int.from_bytes(body[4:4 + w], "big")
    hashed = body[4 + w:4 + w + hlen]
    ulen = int.from_bytes(body[4 + w + hlen:4 + 2 * w + hlen], "big")
    unhashed = body[4 + 2 * w + hlen:4 + 2 * w + hlen + ulen]
    rest = body[4 + 2 * w + hlen + ulen:]
    if len(hashed) != hlen or len(unhashed) != ulen or len(rest) < 2:
        raise Error("truncated signature")
    sig = Signature(body, body[0], stype, algo, HASHES.get(halgo), 4 + w + hlen, left16=rest[:2])
    salt = b""
    if body[0] == 6:
        if len(rest) < 3:
            raise Error("truncated signature")
        slen = rest[2]
        salt = rest[3:3 + slen]
        if len(salt) != slen or SALT_SIZES.get(sig.hash or "") != slen:
            raise Error("bad v6 salt")
        sig.salt = salt
    for area, trusted in ((hashed, True), (unhashed, False)):
        for t, crit, v in _subpackets(area):
            if trusted and crit and t not in _KNOWN_SUB:
                sig.critical_unknown = True
            if not trusted and t not in (16, 32, 33):
                continue
            if t == 2 and len(v) == 4:
                sig.created = int.from_bytes(v, "big")
            elif t == 3 and len(v) == 4:
                sig.expires_after = int.from_bytes(v, "big") or None
            elif t == 9 and len(v) == 4:
                sig.key_expires_after = int.from_bytes(v, "big") or None
            elif t == 27 and v:
                sig.flags = v[0]
            elif t == 29 and v:
                sig.reason = v[0]
            elif t == 33 and len(v) == 21 and v[0] == 4 and sig.version == 4:
                sig.issuer_fpr = v[1:].hex().upper()
            elif t == 33 and len(v) == 33 and v[0] == 6 and sig.version == 6:
                sig.issuer_fpr = v[1:].hex().upper()
            elif t == 16 and len(v) == 8 and not sig.issuer_id and sig.version == 4:
                sig.issuer_id = v.hex().upper()
            elif t == 32:
                sig.embedded.append(v)
    if sig.issuer_fpr and not sig.issuer_id:
        sig.issuer_id = sig.issuer_fpr[:16] if sig.version == 6 else sig.issuer_fpr[-16:]
    off = 2 + len(body) - len(rest) + ((1 + len(salt)) if sig.version == 6 else 0)
    try:
        if algo in (1, 3):
            s, _ = _mpi(body, off)
            sig.mpis = (s,)
        elif algo == 22 and sig.version == 4:
            r, o2 = _mpi(body, off)
            s, _ = _mpi(body, o2)
            sig.mpis = (r, s)
        elif algo == 27:
            sig.mpis = (body[off:off + 64],)
        elif algo in PQC and sig.version == 6:
            es, ms = PQC[algo][4], PQC[algo][5]
            raw = body[off:off + es + ms]
            sig.mpis = (raw[:es], raw[es:]) if len(raw) == es + ms else ()
    except Error:
        sig.mpis = ()
    return sig


def _digest(sig: Signature, data: bytes):
    h = hashlib.new(sig.hash)
    if sig.version == 3:
        h.update(data)
        h.update(sig.body[2:7])   # RFC 4880 §5.2.4: tras los datos, el tipo y la hora (lo resumido de una v3)
        return h.digest()
    if sig.version == 6:
        h.update(sig.salt)        # RFC 9580 §5.2.4: la sal, antes que nada
    h.update(data)
    h.update(sig.body[:sig.hashed_len])
    h.update(bytes([sig.version, 0xFF]) + (sig.hashed_len % (1 << 32)).to_bytes(4, "big"))
    return h.digest()


# Tercera revisión de L3 (T8): el resumen mínimo por algoritmo, en octetos. RFC 9580 §5.2.3.3-5: EdDSALegacy sobre
# Ed25519 y Ed25519, 256 bits; Ed448, 512. draft-ietf-openpgp-pqc-17 §5.2.2 y §9.4: las compuestas ML-DSA + EdDSA, al
# menos 256 bits, también la 31 (ML-DSA-87 + Ed448: el borrador NO exige 512; con la sal de v6 basta la resistencia a
# segunda preimagen). RSA (rev-pkgtofu3, nota 1), también 256: SHA-224 ya no (ningún repositorio de las distribuciones
# ni de los terceros habituales firma con ella; SHA-1 y MD5 ni se entienden).
MIN_DIGEST = {1: 32, 3: 32, 22: 32, 27: 32, 28: 64, 30: 32, 31: 32}
# rev-pkgtofu3 (nota 2): una v3 (las cabeceras de rpm), solo con SHA-2: la RFC 4880 es anterior a SHA-3 y nadie la usa
V3_HASHES = ("sha224", "sha256", "sha384", "sha512")


def _check_math(sig: Signature, key: PubKey, data: bytes) -> bool:
    """La matemática de la firma (y nada más: ni tiempos ni capacidades)."""
    # una cabecera de rpm, con su llave v4: binaria (rev-pkgtofu3, A1: una v4 reescrita como v3 resume lo mismo, con
    # tipo 0xFF; la para aquí y no solo quien llama) y con SHA-2
    v3_rsa = sig.version == 3 and sig.type == 0x00 and key.version == 4 and sig.algo in (1, 3) and \
        sig.hash in V3_HASHES
    if sig.hash is None or sig.critical_unknown or not sig.mpis or (sig.version != key.version and not v3_rsa):
        return False   # (RFC 9580: una llave v6 firma en v6 y una v4 en v4)
    if hashlib.new(sig.hash).digest_size < MIN_DIGEST.get(sig.algo, 0):
        return False
    digest = _digest(sig, data)
    if not hmac.compare_digest(digest[:2], sig.left16):
        return False
    kind = key.material[0]
    if kind == "rsa" and sig.algo in (1, 3):
        info = _DIGESTINFO.get(sig.hash)
        return info is not None and _rsa_ok(key, sig.mpis[0], info + digest)
    if kind == "pqc" and sig.algo == key.algo and sig.algo in PQC:
        # las dos mitades, sobre el mismo resumen (de al menos 256 bits); las dos tienen que verificar
        _k, ml, ed, ed_pk, ml_pk = key.material
        if len(sig.mpis) != 2:
            return False
        if ed == "ed448":
            from arx import ed448
            ed_ok = ed448.verify(ed_pk, digest, sig.mpis[0])
        else:
            ed_ok = ed25519.verify(ed_pk, digest, sig.mpis[0])
        if not ed_ok:
            return False
        from arx import mldsa
        return mldsa.verify(ml, ml_pk, digest, sig.mpis[1])
    if kind == "ed25519" and sig.algo in (22, 27):
        if sig.algo == 22:
            r, s = sig.mpis
            if r.bit_length() > 256 or s.bit_length() > 256:
                return False
            raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            raw = sig.mpis[0]
        if len(raw) != 64:
            return False
        return ed25519.verify(key.material[1], digest, raw)
    return False


def _rsa_ok(key: PubKey, s: int, t: bytes) -> bool:
    """EMSA-PKCS1-v1_5 comparada entera: `s` es la firma de `t` (DigestInfo y resumen) con la llave RSA `key`."""
    _, n, e = key.material
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < RSA_MIN_BITS or e < 3 or s >= n or k < len(t) + 11:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    return hmac.compare_digest(em, b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t)


_SHA1_INFO = bytes.fromhex("3021300906052b0e03021a05000414")


def material_sha256(k: PubKey) -> str:
    """El SHA-256 del material público de la llave: lo mismo que resume su huella v4 (0x99, la longitud y el paquete),
    con SHA-256 (64 hex, mayúsculas)."""
    return hashlib.sha256(_key_blob(k)).hexdigest().upper()


def _pinned_material(primary: PubKey) -> frozenset | None:
    """Si `primary` es una llave oficial fijada por el SHA-256 de su material (archivekeys.MATERIAL_SHA256): los SHA-256
    de sus subllaves fijadas. None si no lo es."""
    if primary.version != 4 or primary.material[0] != "rsa":
        return None
    from arx import archivekeys
    pin = archivekeys.MATERIAL_SHA256.get(primary.fpr)
    if not pin or not hmac.compare_digest(pin[0], material_sha256(primary)):
        return None
    return frozenset(pin[1])


def _legacy_self_ok(sig: Signature, key: PubKey, data: bytes) -> bool:
    """Una autofirma SHA-1 (v4, RSA): su matemática, con SHA-1. La de una llave fijada por el SHA-256 de su material
    (identidades, uniones de subllaves), o una revocación de cualquier llave (solo quita confianza); una firma de datos
    con SHA-1 no vale nunca."""
    if sig.version != 4 or key.version != 4 or sig.algo not in (1, 3) or key.material[0] != "rsa" or \
            len(sig.body) < 4 or sig.body[3] != 2 or sig.critical_unknown or len(sig.mpis) != 1:
        return False
    digest = _digest(dataclasses.replace(sig, hash="sha1"), data)
    return hmac.compare_digest(digest[:2], sig.left16) and _rsa_ok(key, sig.mpis[0], _SHA1_INFO + digest)


def _key_blob(k: PubKey) -> bytes:
    if k.version == 6:
        return b"\x9b" + len(k.body).to_bytes(4, "big") + k.body
    return b"\x99" + len(k.body).to_bytes(2, "big") + k.body


# ── llaveros ────────────────────────────────────────────────────────────────
@dataclass
class Subkey:
    key: PubKey
    flags: int = 0
    expires: int | None = None
    revoked_at: int | None = None
    revoked_soft: bool = False


@dataclass
class Cert:
    """Una llave primaria con lo que de verdad firmó ella misma."""
    key: PubKey
    flags: int = FLAG_CERTIFY | FLAG_SIGN
    expires: int | None = None
    revoked_at: int | None = None
    revoked_soft: bool = False
    subkeys: list[Subkey] = field(default_factory=list)
    uids: list[str] = field(default_factory=list)

    @property
    def fpr(self) -> str:
        return self.key.fpr


def _valid_at(created: int, expires: int | None, revoked_at: int | None, soft: bool, when: int) -> bool:
    if when < created - CLOCK_SKEW_S or (expires is not None and when > expires):
        return False
    if revoked_at is not None and (not soft or when >= revoked_at):
        return False
    return True


MAX_KEYRING = 8 * 1024 * 1024    # revisión M4: un llavero de verdad mide KiB; uno inflado era media hora de CPU
MAX_CERTS = 64                     # por llavero
MAX_SIGS_PER_CERT = 64             # autofirmas por llave; más, y la llave no vale (las de terceros ni se miran)


def keyring_fprs(data: bytes | str) -> list[str]:
    """Las huellas de las primarias de un llavero, sin ninguna cuenta criptográfica (para fijarlas y vigilarlas)."""
    if isinstance(data, str) or data[:5] == b"-----":
        text = data if isinstance(data, str) else data.decode("ascii", "replace")
        data = b"".join(dearmor(m.group(0)) for m in re.finditer(
            r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", text, re.S))
    if len(data) > MAX_KEYRING:
        raise Error("keyring too large")
    out = []
    for tag, body in packets(data):
        if tag == 6 and len(out) < MAX_CERTS:
            try:
                out.append(_pubkey(body, strict=False).fpr)
            except Error:
                continue
    return out


def read_keyring(data: bytes | str, want: set | None = None) -> list[Cert]:
    """Las llaves de un llavero (binario o armado). Solo cuenta lo que firmó cada primaria: capacidades, caducidad,
    subclaves (con su firma cruzada si firman) y revocaciones. Lo que no se entiende se salta; una primaria sin ninguna
    autofirma válida no sale. `want`: solo esas huellas (la huella se calcula antes de ninguna cuenta criptográfica)."""
    if isinstance(data, str) or data[:5] == b"-----":
        text = data if isinstance(data, str) else data.decode("ascii", "replace")
        raw = b"".join(dearmor(m.group(0)) for m in re.finditer(
            r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", text, re.S))
        if not raw:
            raise Error("no key block")
        data = raw
    if len(data) > MAX_KEYRING:
        raise Error("keyring too large")
    certs: list[Cert] = []
    groups: list[list] = []
    for tag, body in packets(data):
        if tag == 6:
            if len(groups) >= MAX_CERTS:
                break
            groups.append([(tag, body)])
        elif groups and len(groups[-1]) < 4096:
            groups[-1].append((tag, body))
    if want is not None:
        wanted = {w.upper() for w in want}
        keep = []
        for g in groups:
            try:
                if _pubkey(g[0][1], strict=False).fpr in wanted:
                    keep.append(g)
            except Error:
                continue
        groups = keep
    for g in groups:
        try:
            c = _cert(g)
        except Error:
            c = None
        if c is not None:
            certs.append(c)
    return certs


MAX_REVOCATIONS = 1024     # R5/T2: revocaciones de la primaria (se miran antes que nada y aparte del tope); más, y la
#                            llave no vale (cerrado, como con las autofirmas)


def _dedupe(group: list) -> list:
    """Las firmas repetidas cuentan una vez, cada una en su sitio: «repetida» es la misma firma bajo la misma identidad
    o subllave (revisión de firmas2: una revocación auténtica de la subllave A colocada antes bajo la B no deja sin
    contar la que está bajo A). Las revocaciones de la primaria, en cualquier sitio, una vez."""
    seen: set = set()
    out, ctx = [], None
    for g in group:
        if g[0] == 6:
            ctx = None
        elif g[0] in (13, 14, 17):
            ctx = (g[0], g[1])
        elif g[0] == 2:
            key = (ctx, g[1]) if g[1][1:2] != b"\x20" else (None, g[1])   # v4/v5/v6: el tipo, en el segundo byte
            if key in seen:
                continue
            seen.add(key)
        out.append(g)
    return out


def _self_ok(primary: PubKey, pinned: frozenset | None, sig: Signature, blob: bytes,
             subkey: PubKey | None = None) -> bool:
    if _check_math(sig, primary, blob):
        return True
    return pinned is not None and (subkey is None or material_sha256(subkey) in pinned) and \
        _legacy_self_ok(sig, primary, blob)


def _revocation_ok(primary: PubKey, sig: Signature, blob: bytes) -> bool:
    # rev-firmas (H2): una revocación, aunque lleve SHA-1, cuenta en cualquier llave: solo quita confianza
    return _check_math(sig, primary, blob) or _legacy_self_ok(sig, primary, blob)


def _cert(group: list) -> Cert | None:
    primary = _pubkey(group[0][1])
    cert = Cert(primary)
    # revisión de L3 (R5): los paquetes repetidos (la misma llave del disco y de la copia sellada) cuentan una vez; las
    # revocaciones de la primaria se miran ANTES y fuera del tope (unas firmas basura delante ya no las esconden); y una
    # llave con más autofirmas que el tope no vale (se falla cerrado, no se miran «las primeras»)
    # rev-firmas (H1): una identidad o una subllave repetida (de otra fuente: la copia de Arx con lo que el disco ya no
    # trae) es la misma, y lo que la sigue le corresponde a ella
    group = _dedupe(group)
    # tercera revisión (T2): con más revocaciones que el tope, la llave tampoco vale (antes se miraban las 1024
    # primeras y una auténtica detrás de 1025 basura no contaba); se cuentan antes de hacer ninguna cuenta
    revocations: list = []
    claimed = 0
    for tag, body in group[1:]:
        if tag != 2:
            continue
        try:
            sig = parse_signature(body)
        except Error:
            continue
        if not _by_primary(sig, primary):
            continue
        if sig.type == 0x20:
            revocations.append(sig)
        else:
            claimed += 1
    if claimed > MAX_SIGS_PER_CERT or len(revocations) > MAX_REVOCATIONS:
        return None
    # una llave oficial fijada por el SHA-256 de su material (archivekeys.MATERIAL_SHA256): sus autofirmas valen también
    # con SHA-1 (la autofirma no añade nada a lo que fija Arx); sus subllaves, solo las fijadas igual
    pinned = _pinned_material(primary)

    def self_ok(sig: Signature, blob: bytes, subkey: PubKey | None = None) -> bool:
        return _self_ok(primary, pinned, sig, blob, subkey)

    def revocation_ok(sig: Signature, blob: bytes) -> bool:
        return _revocation_ok(primary, sig, blob)
    for sig in revocations:
        if revocation_ok(sig, _key_blob(primary)):
            _revoke(cert, sig)
    checked = 0
    best_uid = None
    sub: Subkey | None = None
    uid_blob = b""
    sub_states: list[tuple[Subkey, list[Signature]]] = []
    sub_at: dict = {}            # cuerpo de la subllave → su sitio en sub_states
    cur = -1
    for tag, body in group[1:]:
        if tag in (13, 17):   # identidad (o atributo): sus firmas vienen detrás
            prefix = b"\xb4" if tag == 13 else b"\xd1"
            uid_blob = prefix + len(body).to_bytes(4, "big") + body
            name = body.decode("utf-8", "replace")
            if tag == 13 and name not in cert.uids:
                cert.uids.append(name)
            sub = None
        elif tag == 14:
            if body in sub_at:
                cur = sub_at[body]
                sub = sub_states[cur][0]
                uid_blob = b""
                continue
            try:
                sub = Subkey(_pubkey(body))
            except Error:
                sub = None
                uid_blob = b""
                continue
            sub_states.append((sub, []))
            cur = sub_at[body] = len(sub_states) - 1
            uid_blob = b""
        elif tag == 2:
            try:
                sig = parse_signature(body)
            except Error:
                continue
            if not _by_primary(sig, primary):
                continue
            checked += 1
            if sig.type == 0x20:
                continue   # ya miradas arriba
            if sub is not None and sig.type in (0x18, 0x28):
                sub_states[cur][1].append(sig)
            elif uid_blob and 0x10 <= sig.type <= 0x13:
                if self_ok(sig, _key_blob(primary) + uid_blob) and \
                        (best_uid is None or sig.created >= best_uid.created):
                    best_uid = sig
            elif sig.type == 0x1F and self_ok(sig, _key_blob(primary)):
                if best_uid is None or sig.created >= best_uid.created:
                    best_uid = sig
    if best_uid is None:
        return None
    if best_uid.flags is not None:
        cert.flags = best_uid.flags
    if best_uid.key_expires_after:
        cert.expires = primary.created + best_uid.key_expires_after
    for s, sigs in sub_states:
        blob = _key_blob(primary) + _key_blob(s.key)
        binds = [g for g in sigs if g.type == 0x18 and self_ok(g, blob, s.key)]
        if not binds:
            continue
        legacy = pinned is not None and material_sha256(s.key) in pinned
        # la más nueva; a igual fecha, la unión cuya firma cruzada verifica (la misma unión sin su zona sin resumir
        # verifica igual): la cruzada se prueba solo en las de la fecha más nueva, y una vez por unión
        newest = max(g.created for g in binds)
        last, crossed = max(((g, _backsig_ok(g, primary, s.key, blob, legacy)) for g in binds if g.created == newest),
                            key=lambda t: t[1])
        s.flags = last.flags or 0
        s.expires = s.key.created + last.key_expires_after if last.key_expires_after else None
        if s.flags & FLAG_SIGN and not crossed:
            s.flags &= ~FLAG_SIGN      # sin firma cruzada no firma por la primaria (ataque de subclave ajena)
        for g in sigs:
            if g.type == 0x28 and revocation_ok(g, blob):
                soft = g.reason in REASON_SOFT
                if s.revoked_at is None or not soft or g.created < s.revoked_at:
                    s.revoked_at = g.created if soft else 0
                    s.revoked_soft = soft
        cert.subkeys.append(s)
    return cert


def _revoke(cert: Cert, sig: Signature) -> None:
    soft = sig.reason in REASON_SOFT
    if cert.revoked_at is None or not soft or sig.created < cert.revoked_at:
        cert.revoked_at = sig.created if soft else 0
        cert.revoked_soft = soft


def _by_primary(sig: Signature, primary: PubKey) -> bool:
    if sig.issuer_fpr:
        return sig.issuer_fpr == primary.fpr
    return not sig.issuer_id or sig.issuer_id == primary.keyid


EMBEDDED_MAX = 4           # firmas cruzadas que se prueban por unión: la zona sin resumir la escribe quien toque el llavero


def _backsig_ok(bind: Signature, primary: PubKey, subkey: PubKey, blob: bytes, legacy: bool = False) -> bool:
    """La firma cruzada (0x19) de la subllave, entre las EMBEDDED_MAX primeras que trae la unión (una unión de verdad
    trae una). `legacy`: una subllave fijada por el SHA-256 de su material, también con SHA-1."""
    for raw in bind.embedded[:EMBEDDED_MAX]:
        try:
            emb = parse_signature(raw)
        except Error:
            continue
        if emb.type == 0x19 and (_check_math(emb, subkey, blob) or (legacy and _legacy_self_ok(emb, subkey, blob))):
            return True
    return False


# ── comprobar ───────────────────────────────────────────────────────────────
@dataclass
class Verified:
    primary: str        # huella de la primaria (40 hex, mayúsculas)
    signer: str         # huella de la llave que firmó (la primaria o una subclave)
    created: int


def _signers(certs: list[Cert], sig: Signature):
    """(cert, llave, capacidades, caducidad, revocada_en, blanda, creada) que podrían haber firmado."""
    want_fpr, want_id = sig.issuer_fpr, sig.issuer_id
    for c in certs:
        for k, flags, exp, rev, soft in [(c.key, c.flags, c.expires, c.revoked_at, c.revoked_soft)] + \
                [(s.key, s.flags, s.expires, s.revoked_at, s.revoked_soft) for s in c.subkeys]:
            if want_fpr and k.fpr != want_fpr:
                continue
            if not want_fpr and want_id and k.keyid != want_id:
                continue
            yield c, k, flags, exp, rev, soft


MAX_SIGNATURES = 16      # revisión B4: un Release.gpg con miles de firmas no compra CPU (los de verdad traen 1-3)


def verify_bytes(sig_packets: bytes, data: bytes, certs: list[Cert], now: float | None = None,
                 text: bool = False, alive_at: float | None = None, hashes: set | None = None,
                 v3: bool = False) -> Verified | None:
    """La primera firma de `sig_packets` que una llave de `certs` hizo sobre `data`, válida en el momento en que se
    firmó (llave viva, sin revocar, con capacidad de firma) y no del futuro; None si ninguna. `text`: firma en modo
    texto (0x01) sobre el texto ya canónico. `alive_at` (revisión M1, como gpgv para apt): la llave tiene que seguir
    viva y sin revocar también en ese instante (la hora de confianza): una firma con fecha anterior hecha con una llave
    ya caducada no vale. `hashes`: los algoritmos que anuncia la cabecera «Hash:» (otro no vale). `v3`: también una
    firma v3 RSA (solo las cabeceras de rpm)."""
    if now is None:
        # C2-5: sin una hora de confianza que pase quien llama, la pared, pero nunca por debajo de la última hora
        # autenticada (obstime.trusted_floor): atrasar el reloj no resucita una firma caducada
        now = time.time()
        try:
            from arx import obstime
            now = max(now, obstime.trusted_floor())
        except Exception as _err:  # noqa: BLE001 - sin su estado, la pared (y se cuenta)
            from arx.modules import vitals
            vitals.swallowed("openpgp.verify_bytes.floor", _err)
    try:
        sigs = [parse_signature(b, v3=v3) for t, b in packets(sig_packets) if t == 2][:MAX_SIGNATURES]
    except Error:
        return None
    for sig in sigs:
        if hashes is not None and str(sig.hash or "").upper().replace("_", "-") not in hashes:
            continue
        if sig.type != (0x01 if text else 0x00) or not sig.created or sig.created > now + CLOCK_SKEW_S:
            continue
        if sig.expires_after and now > sig.created + sig.expires_after:
            continue
        for c, k, flags, exp, rev, soft in _signers(certs, sig):
            if not flags & FLAG_SIGN:
                continue
            if not _valid_at(c.key.created, c.expires, c.revoked_at, c.revoked_soft, sig.created):
                continue
            if not _valid_at(k.created, exp, rev, soft, sig.created):
                continue
            if alive_at is not None and not (_valid_at(c.key.created, c.expires, c.revoked_at, c.revoked_soft,
                                                       alive_at) and _valid_at(k.created, exp, rev, soft, alive_at)):
                continue
            if _check_math(sig, k, data):
                return Verified(c.fpr, k.fpr, sig.created)
    return None


def verify_detached(sig: bytes | str, data: bytes, certs: list[Cert], now: float | None = None,
                    alive_at: float | None = None) -> Verified | None:
    """Una firma separada (Release.gpg, una firma binaria) sobre `data`."""
    try:
        raw = dearmor(sig if isinstance(sig, str) else sig.decode("ascii"), "SIGNATURE") \
            if (isinstance(sig, str) or sig[:5] == b"-----") else sig
    except (Error, UnicodeDecodeError):
        return None
    return verify_bytes(raw, data, certs, now, alive_at=alive_at)


def canonical_text(text: str) -> bytes:
    """El texto como se firma en modo texto: cada línea sin espacios ni tabuladores al final y unidas con CRLF."""
    return "\r\n".join(ln.rstrip(" \t\r") for ln in text.split("\n")).encode("utf-8")


_CLEAR_BEGIN = "-----BEGIN PGP SIGNED MESSAGE-----"
_SIG_BEGIN = "-----BEGIN PGP SIGNATURE-----"
_SIG_END = "-----END PGP SIGNATURE-----"


def split_cleartext(raw: bytes) -> tuple[str, bytes]:
    """(texto firmado, paquetes de firma) de un mensaje firmado en claro, con las reglas estrictas de apt 2.x: nada
    antes del encabezado, solo cabeceras «Hash:» antes de la línea en blanco, ni nada que no sea blanco tras el final."""
    if len(raw) > MAX_INPUT:
        raise Error("too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise Error("not utf-8") from e
    lines = text.split("\n")
    if not lines or lines[0].rstrip("\r") != _CLEAR_BEGIN:
        raise Error("data before the signed message")
    i = 1
    while i < len(lines) and lines[i].rstrip("\r"):
        if not lines[i].startswith("Hash:"):
            raise Error("unexpected armor header")
        i += 1
    i += 1
    body: list[str] = []
    while i < len(lines) and lines[i].rstrip("\r") != _SIG_BEGIN:
        ln = lines[i].rstrip("\r")
        if ln.startswith("-"):
            if not ln.startswith("- "):
                raise Error("bad dash escape")
            ln = ln[2:]
        body.append(ln)
        i += 1
    if i >= len(lines):
        raise Error("no signature")
    j = i
    while j < len(lines) and lines[j].rstrip("\r") != _SIG_END:
        j += 1
    if j >= len(lines) or any(x.strip() for x in lines[j + 1:]):
        raise Error("data after the signature")
    sig = dearmor("\n".join(lines[i:j + 1]), "SIGNATURE")
    return "\n".join(body), sig


def verify_cleartext(raw: bytes, certs: list[Cert], now: float | None = None,
                     alive_at: float | None = None) -> tuple[str, Verified] | None:
    """(texto firmado, quién) de un fichero firmado en claro (InRelease), o None si no lo firmó nadie de `certs`."""
    try:
        text, sig = split_cleartext(raw)
        hashes = cleartext_hashes(raw)
    except Error:
        return None
    v = verify_bytes(sig, canonical_text(text), certs, now, text=True, alive_at=alive_at, hashes=hashes)
    return (text, v) if v else None


HASH_NAMES = {2: "SHA1", 8: "SHA256", 9: "SHA384", 10: "SHA512", 11: "SHA224", 12: "SHA3-256", 14: "SHA3-512"}


def cleartext_hashes(raw: bytes) -> set | None:
    """Revisión B4: los algoritmos que declara la cabecera «Hash:» del mensaje firmado en claro (None si no la hay). Uno
    que no se conoce, error (gpg lo rechaza: «invalid armor header»)."""
    out: set = set()
    seen = False
    for line in raw.decode("utf-8", "replace").split("\n")[1:]:
        line = line.rstrip("\r")
        if not line:
            break
        if line.startswith("Hash:"):
            seen = True
            for name in line[5:].split(","):
                name = name.strip().upper()
                if name not in HASH_NAMES.values():
                    raise Error("unknown hash in armor header")
                out.add(name)
    return out if seen else None


def _over_caps(group: list) -> bool:
    """¿Pasa ese grupo (primaria y lo de detrás) de los topes de _cert (revocaciones o autofirmas de la primaria)?"""
    try:
        primary = _pubkey(group[0][1], strict=False)
    except Error:
        return False
    revs = claimed = 0
    for tag, body in _dedupe(group)[1:]:   # como las cuenta _cert
        if tag != 2:
            continue
        try:
            sig = parse_signature(body)
        except Error:
            continue
        if not _by_primary(sig, primary):
            continue
        if sig.type == 0x20:
            revs += 1
        else:
            claimed += 1
    return revs > MAX_REVOCATIONS or claimed > MAX_SIGS_PER_CERT


def encode_packet(tag: int, body: bytes) -> bytes:
    """Un paquete en el formato nuevo (RFC 4880 §4.2.2), con su longitud entera."""
    n = len(body)
    if n < 192:
        head = bytes([n])
    elif n < 8384:
        n -= 192
        head = bytes([(n >> 8) + 192, n & 0xFF])
    else:
        head = b"\xff" + len(body).to_bytes(4, "big")
    return bytes([0xC0 | tag]) + head + body


KEEP_UIDS_MAX = 8          # rev-firmas2: de cuántas identidades conserva decisive() su autofirma (solo las que verifican)
KEEP_TAGS = (2, 6, 13, 14, 17)


def _better_bind(new: Signature, old: Signature | None, primary: PubKey, subkey: PubKey, blob: bytes,
                 pinned) -> bool:
    """¿`new` manda sobre `old`? La más nueva; a igual fecha, la que trae una firma cruzada que verifica."""
    if old is None or new.created > old.created:
        return True
    if new.created < old.created:
        return False
    legacy = pinned is not None and material_sha256(subkey) in pinned
    return _backsig_ok(new, primary, subkey, blob, legacy) and not _backsig_ok(old, primary, subkey, blob, legacy)


def _decisive_revocation(sigs: list) -> list:
    """De las revocaciones que verifican, la que decide: una dura (cualquiera: invalida desde siempre) o, si no hay, la
    blanda más antigua (invalida desde antes)."""
    hard = [s for s in sigs if s[0].reason not in REASON_SOFT]
    if hard:
        return [min(hard, key=lambda s: s[0].created)]
    return [min(sigs, key=lambda s: s[0].created)] if sigs else []


def decisive(data: bytes, want: set | None = None) -> bytes:
    """rev-firmas2: de un llavero (binario), por llave, solo lo que VERIFICA contra su primaria y decide: la primaria, la
    revocación que decide, la autofirma directa más nueva, la autofirma más nueva de cada identidad (de las
    KEEP_UIDS_MAX con la más reciente) y, de cada subllave con una revocación que verifica, la subllave, su unión más
    nueva y su revocación que decide. Lo que alguien añade sin la llave privada no verifica y no entra: nada que añada
    desaloja lo que había. Sin tope que desaloje; los paquetes, en el formato nuevo."""
    groups: list[list] = []
    try:
        for tag, body in packets(data):
            if tag == 6:
                if len(groups) >= MAX_CERTS:
                    break
                groups.append([(tag, body)])
            elif groups and tag in KEEP_TAGS and len(groups[-1]) < 4096:
                groups[-1].append((tag, body))
    except Error:
        pass   # un paquete cortado: lo de antes vale
    wanted = {w.upper() for w in want} if want is not None else None
    merged: dict[str, list] = {}      # la misma llave varias veces (lo conservado y el disco): un solo grupo
    for g in groups:
        try:
            fpr = _pubkey(g[0][1]).fpr
        except Error:
            continue
        if wanted is not None and fpr not in wanted:
            continue
        if fpr in merged:
            merged[fpr] += g[1:]
        else:
            merged[fpr] = list(g)
    out: list[bytes] = []
    for g in merged.values():
        primary = _pubkey(g[0][1])
        pinned = _pinned_material(primary)
        kb = _key_blob(primary)
        revs, direct, uids, subs = [], None, {}, {}
        ctx = None
        for tag, body in _dedupe(g)[1:]:
            if tag in (13, 17):
                ctx = ("u", tag, body)
                continue
            if tag == 14:
                try:
                    ctx = ("s", body, _pubkey(body))
                except Error:
                    ctx = None
                continue
            try:
                sig = parse_signature(body)
            except Error:
                continue
            if not _by_primary(sig, primary):
                continue
            if sig.type == 0x20:
                if _revocation_ok(primary, sig, kb):
                    revs.append((sig, body))
            elif sig.type == 0x1F:
                if _self_ok(primary, pinned, sig, kb) and (direct is None or sig.created >= direct[0].created):
                    direct = (sig, body)
            elif ctx and ctx[0] == "u" and 0x10 <= sig.type <= 0x13:
                ub = (b"\xb4" if ctx[1] == 13 else b"\xd1") + len(ctx[2]).to_bytes(4, "big") + ctx[2]
                if _self_ok(primary, pinned, sig, kb + ub):
                    cur = uids.get(ctx[1:])
                    if cur is None or sig.created >= cur[0].created:
                        uids[ctx[1:]] = (sig, body)
            elif ctx and ctx[0] == "s" and sig.type in (0x18, 0x28):
                blob = kb + _key_blob(ctx[2])
                st = subs.setdefault(ctx[1], {"bind": None, "revs": []})
                if sig.type == 0x28 and _revocation_ok(primary, sig, blob):
                    st["revs"].append((sig, body))
                elif sig.type == 0x18 and _self_ok(primary, pinned, sig, blob, ctx[2]) and \
                        _better_bind(sig, st["bind"][0] if st["bind"] else None, primary, ctx[2], blob, pinned):
                    st["bind"] = (sig, body)
        out.append(encode_packet(6, g[0][1]))
        out += [encode_packet(2, b) for _s, b in _decisive_revocation(revs)]
        if direct is not None:
            out.append(encode_packet(2, direct[1]))
        for (tag, ubody), (_sig, sbody) in sorted(uids.items(), key=lambda kv: kv[1][0].created)[-KEEP_UIDS_MAX:]:
            out += [encode_packet(tag, ubody), encode_packet(2, sbody)]
        for sbody, st in subs.items():
            if st["revs"] or st["bind"] is not None:
                # rev-firmas2 (2.ª): también la subllave sin revocar con su unión más nueva que verifica (con la que
                # firma): sin el llavero del disco, la copia sigue comprobando. Nadie la añade sin la llave privada
                out.append(encode_packet(14, sbody))
                if st["bind"] is not None:
                    out.append(encode_packet(2, st["bind"][1]))
                out += [encode_packet(2, b) for _s, b in _decisive_revocation(st["revs"])]
    return b"".join(out)


def key_groups(data: bytes, want: set | None = None) -> list[tuple[str, list]]:
    """rev-firmas2: los grupos de un llavero (binario), [(huella, [(etiqueta, cuerpo)…])], solo de las llaves `want`, solo
    paquetes de llave (primaria, identidades, subllaves, firmas) y enteros (uno cortado al final, y lo de después,
    fuera)."""
    wanted = {w.upper() for w in want} if want is not None else None
    groups: dict[str, list] = {}        # la misma primaria varias veces en un llavero: un solo grupo, con sus topes
    cur = None
    try:
        for tag, body in packets(data):
            if tag == 6:
                try:
                    fpr = _pubkey(body, strict=False).fpr
                except Error:
                    cur = None
                    continue
                if (wanted is not None and fpr not in wanted) or (fpr not in groups and len(groups) >= MAX_CERTS):
                    cur = None
                    continue
                cur = groups.setdefault(fpr, [(tag, body)])
            elif cur is not None and tag in KEEP_TAGS and len(cur) < 4096:
                cur.append((tag, body))
    except Error:
        pass
    return list(groups.items())


def encode_group(group: list) -> bytes:
    return b"".join(encode_packet(t, b) for t, b in group)


def normalized(data: bytes, want: set | None = None, limit: int = MAX_KEYRING) -> bytes:
    """rev-firmas2: un llavero del disco antes de entrar en la copia de Arx (key_groups), en el formato nuevo, hasta
    `limit`."""
    out, size = [], 0
    for _fpr, g in key_groups(data, want):
        for t, b in g:
            pkt = encode_packet(t, b)
            if size + len(pkt) > limit:
                return b"".join(out)
            out.append(pkt)
            size += len(pkt)
    return b"".join(out)


def merge_certs(blobs: list[bytes], want: set | None = None, trusted: int | None = None) -> list[Cert]:
    """Revisión M1: la misma llave de varios sitios (el llavero del disco y la copia que guardó Arx) en una sola: todas
    sus autofirmas (manda la más nueva) y TODAS sus revocaciones. Una revocación que ya se vio no se pierde aunque
    el llavero del disco sea una copia anterior.
    Cuarta revisión de L3 (B2): `trusted`, el índice de la copia de Arx (sellada). Si juntar un llavero del disco con
    ella pasa de los topes (T2: la llave no valdría), ese llavero se deja fuera para esa llave y se usa la copia de
    Arx (con su revocación, si la tiene)."""
    parts: dict[str, dict[int, list]] = {}
    primary: dict[str, tuple] = {}
    order: list[str] = []
    wanted = {w.upper() for w in want} if want is not None else None
    for idx, data in enumerate(blobs):
        try:
            if isinstance(data, str) or data[:5] == b"-----":
                text = data if isinstance(data, str) else data.decode("ascii", "replace")
                data = b"".join(dearmor(m.group(0)) for m in re.finditer(
                    r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", text, re.S))
            if len(data) > MAX_KEYRING:
                continue
            cur = None
            for tag, body in packets(data):
                if tag == 6:
                    try:
                        fpr = _pubkey(body, strict=False).fpr
                    except Error:
                        cur = None
                        continue
                    if wanted is not None and fpr not in wanted:
                        cur = None
                        continue
                    if fpr not in primary:
                        if len(primary) >= MAX_CERTS:
                            cur = None
                            continue
                        primary[fpr] = (tag, body)
                        order.append(fpr)
                    cur = fpr
                    parts.setdefault(fpr, {}).setdefault(idx, [])
                elif cur is not None and len(parts[cur][idx]) < 4096:
                    parts[cur][idx].append((tag, body))
        except Error:
            continue
    out = []
    for fpr in order:
        srcs = parts.get(fpr) or {}
        if trusted is None:
            chosen = sorted(srcs)
        else:
            chosen = [trusted] if trusted in srcs else []
            for i in sorted(srcs):
                if i == trusted:
                    continue
                trial = [primary[fpr]] + [p for k in chosen + [i] for p in srcs[k]]
                if not _over_caps(trial):
                    chosen.append(i)
        group = [primary[fpr]] + [p for k in chosen for p in srcs[k]]
        try:
            c = _cert(group)
        except Error:
            c = None
        if c is not None:
            out.append(c)
    return out

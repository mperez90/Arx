"""Lector OpenPGP mínimo (RFC 4880/9580, llaves v4): la estructura de un llavero público, sin criptografía.

Lo usan el servicio (arx.modules.repokeys: qué llaves de Arx tiene la base de rpm y si les faltan subclaves o les sobra
una revocada) y packaging/pgp.py (la construcción, la CI y la ceremonia de la llave). Solo biblioteca estándar. La
comprobación criptográfica la hacen gpgv, sqv, apt, dnf y rpm (revisión 0.1.2, 05-A1/A2, S-H4, S-H5).
"""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field

FLAG_CERTIFY, FLAG_SIGN = 0x01, 0x02
# Motivos de revocación en el paquete (RFC 4880 §5.2.3.23). OJO: el menú de `gpg --edit-key … revkey` los numera de otra
# forma («1 = Key has been compromised» escribe el código 2). Solo «comprometida» invalida también las firmas fechadas
# antes de la revocación en sqv y rpm 6 (revisión 0.1.2, S-H2); con «sustituida», una firma antedatada sigue valiendo.
REASON_NONE, REASON_SUPERSEDED, REASON_COMPROMISED, REASON_RETIRED = 0, 1, 2, 3
ALGOS = {1: "rsa", 2: "rsa", 3: "rsa", 16: "elgamal", 17: "dsa", 18: "ecdh", 19: "ecdsa", 22: "eddsa", 25: "x25519",
         27: "ed25519", 28: "x448", 29: "ed448"}


class PGPError(ValueError):
    pass


# ── armadura ────────────────────────────────────────────────────────────────
def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def dearmor(text: str) -> bytes:
    """Todos los bloques «PGP PUBLIC KEY BLOCK» del texto, unidos (un llavero binario). Comprueba el CRC si lo hay."""
    out = b""
    blocks = re.findall(r"-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)-----END PGP PUBLIC KEY BLOCK-----",
                        text, re.S)
    if not blocks:
        raise PGPError("no PGP PUBLIC KEY BLOCK")
    for block in blocks:
        lines = block.replace("\r", "").split("\n")
        # cabeceras (Comment: …) hasta la primera línea en blanco
        if "" in lines and any(":" in ln for ln in lines[: lines.index("")]):
            lines = lines[lines.index("") + 1:]
        body, crc = [], None
        for ln in lines:
            ln = ln.strip()
            if not ln:
                continue
            if ln.startswith("=") and len(ln) == 5:
                crc = ln[1:]
            else:
                body.append(ln)
        data = base64.b64decode("".join(body), validate=True)
        if crc is not None and base64.b64decode(crc) != _crc24(data).to_bytes(3, "big"):
            raise PGPError("armor checksum mismatch")
        out += data
    return out


def read_keyring(path: str) -> bytes:
    with open(path, "rb") as f:
        raw = f.read()
    if raw.lstrip().startswith(b"-----BEGIN"):
        return dearmor(raw.decode("ascii"))
    return raw


# ── paquetes ────────────────────────────────────────────────────────────────
def packets(data: bytes):
    """(tag, cuerpo) de cada paquete; formato antiguo y nuevo (las llaves no usan longitudes parciales)."""
    for tag, body, _raw in raw_packets(data):
        yield tag, body


def raw_packets(data: bytes):
    """(tag, cuerpo, bytes del paquete entero)."""
    i = 0
    while i < len(data):
        start = i
        h = data[i]
        if not h & 0x80:
            raise PGPError(f"not an OpenPGP packet at byte {i}")
        if h & 0x40:                                   # formato nuevo
            tag = h & 0x3F
            o = data[i + 1]
            if o < 192:
                n, i = o, i + 2
            elif o < 224:
                n, i = ((o - 192) << 8) + data[i + 2] + 192, i + 3
            elif o == 255:
                n, i = int.from_bytes(data[i + 2:i + 6], "big"), i + 6
            else:
                raise PGPError("partial body length in a key")
        else:                                          # formato antiguo
            tag, lt = (h >> 2) & 0x0F, h & 0x03
            if lt == 3:
                raise PGPError("indeterminate length in a key")
            size = (1, 2, 4)[lt]
            n, i = int.from_bytes(data[i + 1:i + 1 + size], "big"), i + 1 + size
        if i + n > len(data):
            raise PGPError("truncated packet")
        yield tag, data[i:i + n], data[start:i + n]
        i += n


def _mpi_bits(body: bytes, off: int) -> int:
    return int.from_bytes(body[off:off + 2], "big")


@dataclass
class Sig:
    type: int
    reason: int | None = None            # motivo de revocación (subpaquete 29), código OpenPGP: ver REASON_*
    created: int = 0
    flags: int | None = None
    expires_after: int | None = None     # segundos desde la creación de la llave
    issuer: str = ""                     # huella o id de quien firma (en mayúsculas)


@dataclass
class Subkey:
    fpr: str
    algo: str
    bits: int
    created: int
    flags: int = 0
    expires: int | None = None           # momento absoluto, o None si no caduca
    revoked: bool = False
    revoked_reason: int | None = None    # código OpenPGP (RFC 4880 §5.2.3.23): REASON_COMPROMISED = 2 es la «dura»

    def can_sign(self) -> bool:
        return bool(self.flags & FLAG_SIGN)

    def alive(self, now: float) -> bool:
        return not self.revoked and (self.expires is None or self.expires > now)


@dataclass
class Key(Subkey):
    uids: list[str] = field(default_factory=list)
    subkeys: list[Subkey] = field(default_factory=list)

    @property
    def keyid(self) -> str:
        return self.fpr[-16:]

    def modern(self) -> bool:
        """Primaria que solo certifica, con subclaves de firma: la de después de la ceremonia (05-A2)."""
        return not self.can_sign() and any(s.can_sign() for s in self.subkeys)

    def legacy(self) -> bool:
        return self.can_sign() and not self.subkeys


def _key_material(body: bytes) -> tuple[str, int, int, str]:
    if body[0] != 4:
        raise PGPError(f"key version {body[0]} (only v4 is supported here)")
    created = int.from_bytes(body[1:5], "big")
    algo = ALGOS.get(body[5], str(body[5]))
    bits = _mpi_bits(body, 6) if body[5] in (1, 2, 3) else 0
    fpr = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
    return fpr, created, bits, algo


def _subpackets(data: bytes):
    i = 0
    while i < len(data):
        o = data[i]
        if o < 192:
            n, i = o, i + 1
        elif o < 255:
            n, i = ((o - 192) << 8) + data[i + 1] + 192, i + 2
        else:
            n, i = int.from_bytes(data[i + 1:i + 5], "big"), i + 5
        yield data[i] & 0x7F, data[i + 1:i + n]
        i += n


def _signature(body: bytes) -> Sig | None:
    if body[0] != 4:
        return None
    sig = Sig(type=body[1])
    hlen = int.from_bytes(body[4:6], "big")
    hashed = body[6:6 + hlen]
    ulen = int.from_bytes(body[6 + hlen:8 + hlen], "big")
    unhashed = body[8 + hlen:8 + hlen + ulen]
    for area, trusted in ((hashed, True), (unhashed, False)):
        for t, v in _subpackets(area):
            if t == 2 and trusted:
                sig.created = int.from_bytes(v, "big")
            elif t == 9 and trusted:
                sig.expires_after = int.from_bytes(v, "big")
            elif t == 27 and trusted and v:
                sig.flags = v[0]
            elif t == 29 and trusted and v:
                sig.reason = v[0]
            elif t == 33 and len(v) == 21:
                sig.issuer = v[1:].hex().upper()
            elif t == 16 and not sig.issuer:
                sig.issuer = v.hex().upper()
    return sig


def _by(sig: Sig, primary: str) -> bool:
    return bool(sig.issuer) and primary.endswith(sig.issuer)


def parse(data: bytes) -> list[Key]:
    keys: list[Key] = []
    cur: Key | None = None
    sub: Subkey | None = None
    uid_sigs: list[Sig] = []
    sub_sigs: dict[str, list[Sig]] = {}

    def close():
        if cur is None:
            return
        # capacidades y caducidad de la primaria: su autofirma de identidad más reciente
        best = max((s for s in uid_sigs if _by(s, cur.fpr)), key=lambda s: s.created, default=None)
        if best is not None:
            cur.flags = best.flags if best.flags is not None else FLAG_CERTIFY | FLAG_SIGN
            if best.expires_after:
                cur.expires = cur.created + best.expires_after
        for s in cur.subkeys:
            binds = [g for g in sub_sigs.get(s.fpr, []) if _by(g, cur.fpr) and g.type == 0x18]
            last = max(binds, key=lambda g: g.created, default=None)
            if last is not None:
                s.flags = last.flags or 0
                s.expires = s.created + last.expires_after if last.expires_after else None
            revs = [g for g in sub_sigs.get(s.fpr, []) if _by(g, cur.fpr) and g.type == 0x28]
            s.revoked = bool(revs)
            if revs:
                s.revoked_reason = max(revs, key=lambda g: g.created).reason
        keys.append(cur)

    for tag, body in packets(data):
        if tag == 6:                                   # primaria
            close()
            fpr, created, bits, algo = _key_material(body)
            cur, sub, uid_sigs, sub_sigs = Key(fpr, algo, bits, created), None, [], {}
        elif cur is None:
            raise PGPError("packet before a public key")
        elif tag == 14:                                # subclave
            fpr, created, bits, algo = _key_material(body)
            sub = Subkey(fpr, algo, bits, created)
            cur.subkeys.append(sub)
        elif tag == 13:
            cur.uids.append(body.decode("utf-8", "replace"))
        elif tag == 2:
            sig = _signature(body)
            if sig is None:
                continue
            if sig.type == 0x20 and _by(sig, cur.fpr):
                cur.revoked = True
            elif sub is not None:
                sub_sigs.setdefault(sub.fpr, []).append(sig)
            elif 0x10 <= sig.type <= 0x13 or sig.type == 0x1F:
                uid_sigs.append(sig)
    close()
    if not keys:
        raise PGPError("no public key")
    return keys


def strip_revoked(data: bytes) -> bytes:
    """El llavero sin lo revocado: las subclaves revocadas (y sus firmas) y las primarias revocadas (con todo lo suyo).
    Para rpm: rpm 4.16 no importa una llave con una subclave revocada («key 1 import failed», revisión 0.1.2 S-H5) ni el
    fichero con una primaria revocada (la de P1 al acabar la transición), y tampoco aprendería la revocación; apt, gpgv y
    sqv sí, así que el llavero de APT la conserva. Sin ninguna llave viva, error: un llavero vacío no verifica nada."""
    keys = parse(data)
    revoked_subs = {s.fpr for k in keys for s in k.subkeys if s.revoked}
    revoked_keys = {k.fpr for k in keys if k.revoked}
    if all(k.fpr in revoked_keys for k in keys):
        raise PGPError("every key in the keyring is revoked: nothing left for rpm")
    out, skip_key, skip = [], False, False
    for tag, body, raw in raw_packets(data):
        if tag == 6:
            skip_key = skip = _key_material(body)[0] in revoked_keys
        elif tag == 14:
            skip = skip_key or _key_material(body)[0] in revoked_subs
        if not skip:
            out.append(raw)
    return b"".join(out)


strip_revoked_subkeys = strip_revoked     # el nombre de antes (también quita las primarias revocadas)


def strip_dead(data: bytes, now: float) -> bytes:
    """0.1.2 · lim-confianza (L3-4): el llavero sin lo revocado NI lo caducado a la hora `now` (la de confianza,
    trusttime). rpm 4.x no mira la caducidad de una subclave ni aprende revocaciones: lo que no esté en su base, no lo
    acepta. Si no queda ninguna subclave de firma viva, error (mejor que dejar una caducada)."""
    keys = parse(data)
    dead = {s.fpr for k in keys for s in k.subkeys if not s.alive(now)}
    revoked_keys = {k.fpr for k in keys if k.revoked}
    if not any(s.alive(now) and s.can_sign() for k in keys if k.fpr not in revoked_keys for s in k.subkeys) and \
            not any(k.can_sign() and k.alive(now) for k in keys):
        raise PGPError("no signing key left alive at that time")
    out, skip_key, skip = [], False, False
    for tag, body, raw in raw_packets(data):
        if tag == 6:
            skip_key = skip = _key_material(body)[0] in revoked_keys
        elif tag == 14:
            skip = skip_key or _key_material(body)[0] in dead
        if not skip:
            out.append(raw)
    return b"".join(out)


def armor(data: bytes) -> str:
    """Un bloque «PGP PUBLIC KEY BLOCK» (RFC 4880 §6.2) con su suma CRC-24."""
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    crc = base64.b64encode(_crc24(data).to_bytes(3, "big")).decode("ascii")
    return "\n".join(["-----BEGIN PGP PUBLIC KEY BLOCK-----", "", *lines, "=" + crc,
                      "-----END PGP PUBLIC KEY BLOCK-----"])

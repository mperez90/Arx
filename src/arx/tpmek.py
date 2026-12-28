"""Arx · tpmek: la llave de fábrica del TPM (EK) como identidad de un servidor (0.1.3, nodo verificado).

Un TPM lleva de fábrica una llave que no sale de él y un certificado de su fabricante que la nombra. Con eso, un servidor
propio, que no tiene un proveedor de nube que firme por él, puede probar que es un equipo distinto de los demás:

  1. el nodo enseña el certificado del EK y el nombre de su llave de almacenamiento (tpmseal.create_primary);
  2. la autoridad comprueba la cadena (attest_x509) y cifra un secreto para ese EK y ese nombre (TPM2_MakeCredential,
     aquí en Python: la autoridad no necesita un TPM);
  3. solo el TPM que tiene las dos llaves lo abre (TPM2_ActivateCredential), y el nodo firma con él sus latidos.

El EK de fábrica solo descifra: no firma nada, y por eso hace falta el reto. El nodo hace el paso 3 una vez por reto.
Referencias: TPM 2.0 Library partes 1 (24, credenciales) y 3; TCG EK Credential Profile 2.x (plantillas e índices).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

from arx import tpmseal as T
from arx import x509min

NV_CERT = {"ecc": 0x01C0000A, "rsa": 0x01C00002}         # el certificado; +1, el nonce de la plantilla, y +2, la plantilla
PERSISTENT = {"ecc": 0x81010002, "rsa": 0x81010001}
NV_CHAIN = 0x01C00100
MAX_CERT, NV_CHUNK, CHAIN_INDICES = 6000, 512, 8
RH_ENDORSEMENT = 0x4000000B
CC_NV_READ, CC_NV_READPUBLIC, CC_READ_PUBLIC = 0x14E, 0x169, 0x173
CC_ACTIVATE, CC_POLICY_SECRET = 0x147, 0x151
EK_POLICY = bytes.fromhex("837197674484B3F81A90CC8D46A5D724FD52D76E06520B64F2A1DA1B331469AA")
P256 = x509min.CURVES["1.2.840.10045.3.1.7"]
ERRORS = (OSError, T.TPMError, ValueError, struct.error, IndexError, KeyError)


class NotThisKey(ValueError):
    """La llave del certificado no es la de este TPM."""


# ── AES-128, solo cifrar (lo que pide CFB) ───────────────────────────────────
def _sbox() -> bytes:
    box, p, q = [0] * 256, 1, 1
    while True:
        p ^= (p << 1) ^ (0x11B if p & 0x80 else 0)
        for s in (1, 2, 4):
            q ^= q << s & 0xFF
        q ^= 0x09 if q & 0x80 else 0
        box[p] = 0x63 ^ q ^ ((q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)) & 0xFF
        if p == 1:
            box[0] = 0x63
            return bytes(box)


_S = _sbox()


def _aes128(key: bytes):
    """La función que cifra un bloque con esa llave. No es de tiempo constante: aquí cada llave se usa una sola vez."""
    words, rcon = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        w = list(words[-1])
        if i % 4 == 0:
            w = [_S[b] for b in w[1:] + w[:1]]
            w[0] ^= rcon
            rcon = rcon << 1 ^ (0x11B if rcon & 0x80 else 0)
        words.append([a ^ b for a, b in zip(w, words[i - 4], strict=True)])
    rounds = [sum(words[i:i + 4], []) for i in range(0, 44, 4)]

    def x2(b: int) -> int:
        return b << 1 ^ (0x11B if b & 0x80 else 0)

    def block(data: bytes) -> bytes:
        s = [a ^ b for a, b in zip(data, rounds[0], strict=True)]
        for r in range(1, 11):
            s = [_S[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if r < 10:
                mixed = []
                for c in range(0, 16, 4):
                    a = s[c:c + 4]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    mixed += [a[i] ^ t ^ x2(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                s = mixed
            s = [a ^ b for a, b in zip(s, rounds[r], strict=True)]
        return bytes(s)
    return block


def _cfb(key: bytes, data: bytes) -> bytes:
    """AES-128-CFB con vector inicial cero (el cifrado de la parte protegida de una credencial)."""
    enc, last, out = _aes128(key), bytes(16), b""
    for i in range(0, len(data), 16):
        part = data[i:i + 16]
        last = bytes(a ^ b for a, b in zip(part, enc(last), strict=False))
        out += last
    return out


# ── la autoridad: cifrar un secreto para un EK y un nombre ───────────────────
def _oaep(n: int, e: int, message: bytes, label: bytes) -> bytes:
    size, h = (n.bit_length() + 7) // 8, 32
    if len(message) > size - 2 * h - 2:
        raise ValueError("message too long")

    def mgf(seed: bytes, length: int) -> bytes:
        return b"".join(hashlib.sha256(seed + struct.pack(">I", i)).digest() for i in range(-(-length // h)))[:length]
    db = hashlib.sha256(label).digest() + bytes(size - len(message) - 2 * h - 2) + b"\x01" + message
    seed = secrets.token_bytes(h)
    masked = T._xor(db, mgf(seed, len(db)))
    em = b"\0" + T._xor(seed, mgf(masked, h)) + masked
    return pow(int.from_bytes(em, "big"), e, n).to_bytes(size, "big")


def make_credential(key: tuple, name: bytes, secret: bytes) -> tuple[bytes, bytes]:
    """(credencial, secreto cifrado) para TPM2_ActivateCredential. `key`: la llave del certificado (x509min.Cert.key).
    ValueError si no es de las que llevan las plantillas de fábrica (RSA 2048, P-256)."""
    if len(secret) > 32:
        raise ValueError("secret too long")
    if key[0] == "rsa" and key[1].bit_length() == 2048 and key[1] & 1 and 3 <= key[2] < 1 << 32:
        seed = secrets.token_bytes(32)
        hidden = _oaep(key[1], key[2], seed, b"IDENTITY\0")
    elif key[0] == "ec" and key[1] is P256 and P256.on(*key[2]):
        d = secrets.randbelow(P256.n - 1) + 1
        ex, ey = P256.mul2(d, 0, key[2])
        zx, _zy = P256.mul2(0, d, key[2])
        x, y, z, px = (v.to_bytes(32, "big") for v in (ex, ey, zx, key[2][0]))
        seed = T.kdfe(z, b"IDENTITY", x, px, 256)
        hidden = T._b2(x) + T._b2(y)
    else:
        raise ValueError("not a key of the factory templates")
    identity = _cfb(T.kdfa(seed, b"STORAGE", name, b"", 128), T._b2(secret))
    mac = hmac.new(T.kdfa(seed, b"INTEGRITY", b"", b"", 256), identity + name, hashlib.sha256).digest()
    return T._b2(mac) + identity, hidden


# ── el nodo ──────────────────────────────────────────────────────────────────
def _nv(t, index: int) -> bytes | None:
    """Lo que guarda un índice de la memoria del TPM; None si no existe o no se deja leer."""
    try:
        _h, out = t.run(CC_NV_READPUBLIC, [index], b"")
        public, _ = T._take2(out, 0)
        _policy, off = T._take2(public, 10)
        size = struct.unpack(">H", public[off:off + 2])[0]
    except T.TPMError as e:
        if e.rc & 0xFF == T.RC_HANDLE:
            return None
        raise
    if not 0 < size <= MAX_CERT:
        return None
    for auth in (index, T.TPM_RH_OWNER):
        data = b""
        try:
            while len(data) < size:
                _h, out = t.run(CC_NV_READ, [auth, index], struct.pack(">HH", min(NV_CHUNK, size - len(data)), len(data)),
                                pw=True)
                part, _ = T._take2(out, 0)
                if not part:
                    return None
                data += part
            return data
        except T.TPMError as e:
            if e.rc < 0 or e.transient:
                raise
            continue
    return None


def _ders(data: bytes) -> list[bytes]:
    """Los certificados que hay seguidos en `data` (los índices llevan relleno detrás)."""
    out, pos = [], 0
    while data[pos:pos + 1] == b"\x30" and pos + 4 <= len(data):
        first = data[pos + 1]
        n = first & 0x7F if first & 0x80 else 0
        size = 2 + n + (int.from_bytes(data[pos + 2:pos + 2 + n], "big") if n else first)
        if n > 2 or pos + size > len(data):
            break
        out.append(data[pos:pos + size])
        pos += size
    return out


def _template(kind: str) -> bytes:
    head = struct.pack(">HHI", 0x0001 if kind == "rsa" else T.TPM_ALG_ECC, T.TPM_ALG_SHA256, 0x000300B2) + \
        T._b2(EK_POLICY) + struct.pack(">HHHH", T.TPM_ALG_AES, 128, T.TPM_ALG_CFB, T.TPM_ALG_NULL)
    if kind == "rsa":
        return head + struct.pack(">HI", 2048, 0) + T._b2(bytes(256))
    return head + struct.pack(">HH", T.TPM_ECC_NIST_P256, T.TPM_ALG_NULL) + T._b2(bytes(32)) + T._b2(bytes(32))


def _is_key(public: bytes, key: tuple) -> bool:
    """¿Es esta parte pública (TPMT_PUBLIC) la llave del certificado?"""
    if key[0] == "ec":
        x, y = (v.to_bytes(32, "big") for v in key[2]) if key[1] is P256 else (b"", b"")
        return bool(x) and public.endswith(T._b2(x) + T._b2(y))
    size = (key[1].bit_length() + 7) // 8
    return public[:2] == b"\x00\x01" and public.endswith(T._b2(key[1].to_bytes(size, "big")))


def _load_ek(t, kind: str, key: tuple) -> int:
    """El manejador del EK del certificado: el que dejó puesto el fabricante, o vuelto a crear con su plantilla."""
    try:
        _h, out = t.run(CC_READ_PUBLIC, [PERSISTENT[kind]], b"")
        if _is_key(T._take2(out, 0)[0], key):
            return PERSISTENT[kind]
    except T.TPMError:
        pass
    templates = [_template(kind)]
    stored = _nv(t, NV_CERT[kind] + 2)
    if stored:
        nonce, sizes = _nv(t, NV_CERT[kind] + 1), (256,) if kind == "rsa" else (32, 32)
        if nonce and len(nonce) <= sizes[0]:                 # el perfil de TCG: el nonce va al principio de `unique`
            empty = b"".join(T._b2(b"") for _ in sizes)
            if stored.endswith(empty):
                stored = stored[:-len(empty)] + b"".join(
                    T._b2((nonce if i == 0 else b"").ljust(s, b"\0")) for i, s in enumerate(sizes))
        templates.insert(0, stored)
    problem: Exception = NotThisKey("the endorsement key does not match its certificate")
    for template in templates:
        try:
            (h,), out = t.run(T.CC_CREATE_PRIMARY, [RH_ENDORSEMENT], T._b2(T._b2(b"") + T._b2(b"")) + T._b2(template)
                              + T._b2(b"") + struct.pack(">I", 0), pw=True, out_handles=1)
        except T.TPMError as e:
            problem = e
            continue
        t.loaded.append(h)
        if _is_key(T._take2(out, 0)[0], key):
            return h
        t.flush(h)
    raise problem


def read() -> dict | None:
    """{"kind", "cert", "chain", "name", "public"} de este TPM; None si no lo hay o no trae certificado de fábrica."""
    try:
        return _read() if T.available() else None
    except ERRORS:
        return None


def _read() -> dict | None:
    with T._Tpm(T._device()) as t:
        for kind, index in NV_CERT.items():
            certs = _ders(_nv(t, index) or b"")
            if not certs:
                continue
            try:
                key = x509min.Cert(certs[0]).key
                if not (key[0] == "rsa" and key[1].bit_length() == 2048 or key[0] == "ec" and key[1] is P256):
                    continue
            except ERRORS:
                continue
            chain = b""
            for i in range(CHAIN_INDICES):
                part = _nv(t, NV_CHAIN + i)
                if not part:
                    break
                chain += part
            h, public, name = t.create_primary()
            t.flush(h)
            return {"kind": kind, "cert": certs[0], "chain": (certs[1:] + _ders(chain))[:CHAIN_INDICES], "name": name,
                    "public": public}
    return None


def activate(kind: str, cert: bytes, blob: bytes, hidden: bytes) -> bytes | None:
    """El secreto de un reto, si es para el EK y la llave de almacenamiento de este TPM; None si no abre."""
    try:
        return _activate(kind, cert, blob, hidden)
    except ERRORS:
        return None


def _activate(kind: str, cert: bytes, blob: bytes, hidden: bytes) -> bytes | None:
    key = x509min.Cert(cert).key
    with T._Tpm(T._device()) as t:
        ek = _load_ek(t, kind, key)
        srk, _pub, _name = t.create_primary()
        (ses,), _out = t.run(T.CC_START_AUTH, [T.TPM_RH_NULL, T.TPM_RH_NULL], T._b2(secrets.token_bytes(32)) + T._b2(b"")
                             + bytes([T.TPM_SE_POLICY]) + struct.pack(">HH", T.TPM_ALG_NULL, T.TPM_ALG_SHA256),
                             out_handles=1)
        t.loaded.append(ses)
        t.run(CC_POLICY_SECRET, [RH_ENDORSEMENT, ses], T._b2(b"") * 3 + struct.pack(">i", 0), pw=True)
        # dos autorizaciones: la llave de almacenamiento, con su contraseña vacía; el EK, con su política
        auth = struct.pack(">I", T.TPM_RS_PW) + T._b2(b"") + bytes([T.ATTR_CONTINUE]) + T._b2(b"") + \
            struct.pack(">I", ses) + T._b2(secrets.token_bytes(32)) + bytes([T.ATTR_CONTINUE]) + T._b2(b"")
        body = struct.pack(">III", srk, ek, len(auth)) + auth + T._b2(blob) + T._b2(hidden)
        out = t._xfer(struct.pack(">HII", T.TPM_ST_SESSIONS, 10 + len(body), CC_ACTIVATE) + body)
        secret, _ = T._take2(out, 4)
        return secret or None


# ── 0.1.3 (A33): ¿es el chip que dice su certificado? ───────────────────────
def examine(get=None, pool: list | None = None, at: int | None = None) -> dict:
    """Quién responde por el TPM de este servidor, preguntado aquí mismo: {"state", "why", "maker", "srk", "new"}. La prueba
    es un reto que solo abre la llave de fábrica del certificado y solo si la llave con la que Arx sella está en ese chip.

      none      no hay TPM, o no contesta como uno          program  lo presta un programa de este servidor
      busy      no contestó ahora                           bare     no trae certificado de fábrica
      closed    no deja usar su llave de fábrica            foreign  la llave del certificado no es la de este TPM
      unknown   la llave es la suya; quién lo hizo, no consta entre los fabricantes fijados ("cert" y "chain", para follow)
      vouched   todo casa: lo hizo ese fabricante

    `get(url)` baja la autoridad intermedia que falte, solo de los servidores de los fabricantes; lo bajado que encadena
    vuelve en "new". `pool`: lo que se bajó otras veces (se comprueba siempre)."""
    if not T.available():
        return {"state": "busy", "why": str(T._state.get("why") or "?")[:120]} if T.refused() else {"state": "none"}
    if T.by_program():
        return {"state": "program"}
    try:
        got = _read()
        if got is None:
            return {"state": "bare"}
        leaf = x509min.Cert(got["cert"])
        out = {"state": "foreign", "srk": got["name"].hex()}
        if not got["public"].startswith(T.srk_template()[:-4]):       # no es una llave que no sale del chip
            return out
        secret = secrets.token_bytes(32)
        try:
            if _activate(got["kind"], got["cert"], *make_credential(leaf.key, got["name"], secret)) != secret:
                return out
        except NotThisKey:
            return out
        except T.TPMError as e:
            if e.rc < 0 or e.transient:
                raise
            return {**out, "state": "closed", "why": str(e)[:120]}
    except ERRORS as e:
        return {"state": "busy", "why": str(e)[:120]}
    return {**out, **follow(got["cert"], got["chain"], get, pool, at)}


def follow(cert: bytes, chain: list, get=None, pool: list | None = None, at: int | None = None) -> dict:
    """Hasta qué fabricante llega un certificado del que el TPM ya probó tener la llave. No abre el TPM."""
    from arx import attest_x509, tpm_roots
    at = int(time.time()) if at is None else at
    leaf, out = x509min.Cert(cert), {}
    trust = attest_x509.Trust(tpm=x509min.load(map(base64.b64decode, tpm_roots.TPM)), pool=x509min.load(pool))
    try:
        bad = attest_x509.ek_chain(leaf, chain, trust, at)
        url = ((bad or {}).get("need") or {}).get("aia")
        if url and get is not None:
            more = attest_x509.intermediate(get(url), "tpm", trust.tpm, trust.pool, get, at)
            trust.pool += x509min.load(more)
            out["new"], bad = more, attest_x509.ek_chain(leaf, chain, trust, at)
    except ERRORS as e:
        bad = {"why": str(e)[:120]}
    return {**out, "maker": leaf.issuer_name[:80],
            **({"state": "unknown", "why": bad.get("why"), "cert": cert, "chain": chain} if bad else {"state": "vouched"})}

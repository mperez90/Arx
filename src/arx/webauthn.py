"""Arx · webauthn — verificar passkeys (W3C Web Authentication nivel 3), solo con la stdlib.

Para qué (revisión 0.1.2, 01-M3): a la pantalla de la consola se entraba con UN código TOTP de 6 dígitos. Una passkey
es otra cosa: el navegador firma un desafío nuevo con una llave que no sale del autenticador (el teléfono, el llavero
del sistema, una llave FIDO2), la firma va atada al origen (no se puede pescar desde otro dominio) y, con
`userVerification: required`, lleva dentro que la persona puso su PIN o su huella: dos factores en un gesto, y en el
servidor solo queda la mitad pública.

Lo que hay aquí es la parte de la «relying party» de las secciones 7.1 y 7.2 de la especificación que hace falta para
eso, y nada más:

  · un decodificador CBOR mínimo (RFC 8949: enteros, cadenas, listas y mapas de longitud definida; lo que no es eso,
    no es un autenticador de fiar);
  · los datos del autenticador (rpIdHash, banderas, contador, credencial y su clave pública COSE);
  · claves ES256 (ECDSA P-256, COSE -7) y EdDSA (Ed25519, COSE -8): con esas dos entran todas las passkeys de hoy;
  · registro: se guarda la clave pública que viene en `authData`. La declaración de atestación NO se comprueba
    (se pide «none»): a una consola propia le da igual de qué marca es la llave; le importa que sea la misma mañana;
  · entrada: tipo, desafío, origen, rpIdHash, presencia (UP), verificación (UV) y la firma sobre
    authData ‖ SHA-256(clientDataJSON). El contador que retrocede es una llave clonada: se rechaza.

Probado contra los vectores de la propia especificación (sección 16: 16.2 «ES256 sin atestación» y 16.11 «Ed25519»).
Nada de lo que entra es de fiar: `Bad` con el motivo, nunca otra excepción.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct

from arx import ed25519, p256

FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT, FLAG_ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
ALGS = {-7: "ES256", -8: "EdDSA"}
MAX_CBOR = 16 * 1024
MAX_DEPTH = 8
MAX_ITEMS = 64
MAX_CRED_ID = 1023
MAX_CLIENT_DATA = 4096


class Bad(Exception):
    """Lo que llegó no es una ceremonia WebAuthn válida para esta consola. El texto es el motivo (corto, en inglés)."""


# ── base64url ────────────────────────────────────────────────────────────────
_B64U = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64u(text) -> bytes:
    if not isinstance(text, str) or len(text) > 8192 or not set(text) <= _B64U:
        raise Bad("base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise Bad("base64url") from None


# ── CBOR mínimo ──────────────────────────────────────────────────────────────
def _cbor(data: bytes, i: int, depth: int):
    if depth > MAX_DEPTH or i >= len(data):
        raise Bad("cbor")
    major, info = data[i] >> 5, data[i] & 0x1F
    i += 1
    if info < 24:
        n = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if i + size > len(data):
            raise Bad("cbor")
        n = int.from_bytes(data[i:i + size], "big")
        i += size
    else:
        raise Bad("cbor")              # longitudes indefinidas y valores reservados: no
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        if i + n > len(data):
            raise Bad("cbor")
        raw = data[i:i + n]
        if major == 2:
            return bytes(raw), i + n
        try:
            return raw.decode("utf-8"), i + n
        except UnicodeDecodeError:
            raise Bad("cbor") from None
    if major == 4:
        if n > MAX_ITEMS:
            raise Bad("cbor")
        out = []
        for _ in range(n):
            v, i = _cbor(data, i, depth + 1)
            out.append(v)
        return out, i
    if major == 5:
        if n > MAX_ITEMS:
            raise Bad("cbor")
        d = {}
        for _ in range(n):
            k, i = _cbor(data, i, depth + 1)
            if not isinstance(k, (int, str)) or k in d:
                raise Bad("cbor")      # claves repetidas o raras: dos lectores podrían entender cosas distintas
            d[k], i = _cbor(data, i, depth + 1)
        return d, i
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], i
    raise Bad("cbor")                  # etiquetas y coma flotante: un autenticador no las manda aquí


def cbor_decode(data: bytes, whole: bool = True):
    """El valor CBOR al principio de `data` (y, con `whole=False`, cuántos bytes ocupa)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_CBOR:
        raise Bad("cbor")
    try:
        value, end = _cbor(bytes(data), 0, 0)
    except RecursionError:
        raise Bad("cbor") from None
    if whole and end != len(data):
        raise Bad("cbor")
    return value if whole else (value, end)


# ── la clave pública de la credencial (COSE) ─────────────────────────────────
def cose_public(key) -> dict:
    """{alg, public (hex)} de una COSE_Key ES256 o EdDSA válida (el punto está en la curva; la clave no es de orden
    pequeño)."""
    if not isinstance(key, dict):
        raise Bad("cose")
    alg = ALGS.get(key.get(3))
    if alg == "ES256" and key.get(1) == 2 and key.get(-1) == 1:
        x, y = key.get(-2), key.get(-3)
        if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 32 and len(y) == 32):
            raise Bad("cose")
        point = b"\x04" + x + y
        if p256.decode_point(point) is None:
            raise Bad("cose")
        return {"alg": alg, "public": point.hex()}
    if alg == "EdDSA" and key.get(1) == 1 and key.get(-1) == 6:
        x = key.get(-2)
        if not (isinstance(x, bytes) and ed25519.valid_public(x)):
            raise Bad("cose")
        return {"alg": alg, "public": x.hex()}
    raise Bad("algorithm")


# ── los datos del autenticador ───────────────────────────────────────────────
def parse_auth_data(data: bytes) -> dict:
    if not isinstance(data, (bytes, bytearray)) or not 37 <= len(data) <= MAX_CBOR:
        raise Bad("authData")
    data = bytes(data)
    out = {"rp_id_hash": data[:32], "flags": data[32], "sign_count": struct.unpack(">I", data[33:37])[0]}
    i = 37
    if out["flags"] & FLAG_AT:
        if len(data) < i + 18:
            raise Bad("authData")
        n = struct.unpack(">H", data[i + 16:i + 18])[0]
        if n == 0 or n > MAX_CRED_ID or len(data) < i + 18 + n:
            raise Bad("authData")
        out["aaguid"] = data[i:i + 16]
        out["credential_id"] = data[i + 18:i + 18 + n]
        key, used = cbor_decode(data[i + 18 + n:], whole=False)
        out["public"] = cose_public(key)
        i += 18 + n + used
    if out["flags"] & FLAG_ED:
        _ext, used = cbor_decode(data[i:], whole=False)
        i += used
    if i != len(data):
        raise Bad("authData")
    return out


def _client_data(raw: bytes, kind: str, challenge: bytes, origins) -> dict:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_CLIENT_DATA:
        raise Bad("clientData")
    try:
        c = json.loads(bytes(raw).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Bad("clientData") from None
    if not isinstance(c, dict) or c.get("type") != kind:
        raise Bad("type")
    got = c.get("challenge")
    if not isinstance(got, str) or not got.isascii() or not hmac.compare_digest(got, b64u(challenge)):
        raise Bad("challenge")
    if not isinstance(c.get("origin"), str) or c["origin"] not in set(origins):   # 0.1.2 (C5): una lista lanzaba
        raise Bad("origin")
    if c.get("crossOrigin") is True or c.get("topOrigin") is not None:
        raise Bad("crossOrigin")       # la pantalla no vive dentro de un marco de otro sitio (CSP frame-ancestors)
    return c


def _check_flags(auth: dict, rp_id: str, require_uv: bool) -> None:
    if not hmac.compare_digest(auth["rp_id_hash"], hashlib.sha256(rp_id.encode()).digest()):
        raise Bad("rpId")
    if not auth["flags"] & FLAG_UP:
        raise Bad("presence")
    if require_uv and not auth["flags"] & FLAG_UV:
        raise Bad("verification")
    if auth["flags"] & FLAG_BS and not auth["flags"] & FLAG_BE:
        raise Bad("flags")             # «copiada» sin ser «copiable»: banderas imposibles (§6.1)


# ── registro (§7.1) y entrada (§7.2) ─────────────────────────────────────────
def _edge(fn):
    """Revisión 0.1.2 (C5): en el borde, cualquier cosa que no sea `Bad` también es `Bad` (un tipo raro en lo que manda
    el navegador lanzaba TypeError, la conexión moría sin respuesta y el fallo no contaba)."""
    import functools

    @functools.wraps(fn)
    def wrapped(*a, **k):
        try:
            return fn(*a, **k)
        except Bad:
            raise
        except Exception as e:  # noqa: BLE001
            raise Bad("error") from e
    return wrapped


@_edge
def verify_registration(client_data_json: bytes, attestation_object: bytes, challenge: bytes, origins, rp_id: str,
                        require_uv: bool = True) -> dict:
    """La credencial nueva: {id (base64url), alg, public (hex), sign_count, flags}. `Bad` si algo no cuadra."""
    _client_data(client_data_json, "webauthn.create", challenge, origins)
    att = cbor_decode(attestation_object)
    if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes) or not isinstance(att.get("fmt"), str):
        raise Bad("attestation")
    auth = parse_auth_data(att["authData"])
    _check_flags(auth, rp_id, require_uv)
    if "public" not in auth:
        raise Bad("no credential")
    return {"id": b64u(auth["credential_id"]), **auth["public"], "sign_count": auth["sign_count"],
            "flags": auth["flags"]}


@_edge
def verify_assertion(credential: dict, client_data_json: bytes, authenticator_data: bytes, signature: bytes,
                     challenge: bytes, origins, rp_id: str, require_uv: bool = True) -> dict:
    """{sign_count, flags} de una entrada válida con esa credencial ({alg, public, sign_count}). `Bad` si no."""
    _client_data(client_data_json, "webauthn.get", challenge, origins)
    auth = parse_auth_data(authenticator_data)
    if auth["flags"] & FLAG_AT:
        raise Bad("authData")
    _check_flags(auth, rp_id, require_uv)
    signed = bytes(authenticator_data) + hashlib.sha256(bytes(client_data_json)).digest()
    try:
        public = bytes.fromhex(str(credential.get("public") or ""))
    except ValueError:
        raise Bad("credential") from None
    if not isinstance(signature, (bytes, bytearray)):
        raise Bad("signature")
    if credential.get("alg") == "ES256":
        rs = p256.parse_der(bytes(signature))
        ok = rs is not None and p256.verify(public, signed, *rs)
    elif credential.get("alg") == "EdDSA":
        ok = len(signature) == 64 and ed25519.verify(public, signed, bytes(signature))
    else:
        raise Bad("algorithm")
    if not ok:
        raise Bad("signature")
    try:
        stored = int(credential.get("sign_count") or 0)
    except (TypeError, ValueError):
        stored = 0
    # §7.2 paso 22: un contador que no avanza (cuando alguno de los dos no es cero) es otra copia de la llave. Las
    # passkeys sincronizadas mandan siempre 0, y eso vale
    if (stored or auth["sign_count"]) and auth["sign_count"] <= stored:
        raise Bad("cloned")
    return {"sign_count": auth["sign_count"], "flags": auth["flags"]}

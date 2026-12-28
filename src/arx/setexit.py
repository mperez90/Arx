"""0.1.3: el valor de salida del conjunto del núcleo, guardado para las 12 palabras de cada cuenta.

El conjunto que guarda los secretos de los códigos lleva un valor al azar de un solo uso (bpflsm, mapa `exit`). Aquí está
lo que lo conserva fuera del núcleo: cada cuenta tiene una llave pública X25519 que sale de sus 12 palabras (scrypt, con
sal y etiqueta propias: no es el hash con el que se comprueban) y el valor se cifra para cada una (sealbox.seal_to), atado
a este arranque, a ese conjunto y a esa cuenta. Quien tiene las palabras abre su sobre; el servidor, sin ellas, no.

Funciones puras sobre las cuentas y el documento; quién las llama y cuándo: modules/setrecover.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from arx import sealbox

FILE = "set-exit.json"
WORDS_N = 2 ** 15              # el coste de la semilla (accounts.SEED_SCRYPT_N): 128 bits al azar, no una clave elegida
WORDS_LABEL = b"arx-set-exit-words-v1|"
BOX_LABEL = "arx-set-exit-v1"
VALUE_LEN = 32
GENS_MAX = 4                   # el valor en vigor y los de antes: el fichero se escribe antes que el núcleo
GOOD = ("active", "pending")   # las cuentas para las que se guarda


def words_secret(ent: bytes, salt: bytes) -> bytes:
    """La llave privada que sale de las 12 palabras (su entropía, 16 bytes) con la sal de la cuenta."""
    if len(ent) != 16 or len(salt) != 16:
        raise ValueError("recovery words")
    return hashlib.scrypt(WORDS_LABEL + ent, salt=salt, n=WORDS_N, r=8, p=1, dklen=32, maxmem=128 * 1024 * 1024)


def words_public(ent: bytes) -> dict:
    """Lo que se anota junto al hash de la semilla: la llave pública y su sal. Las versiones de antes no lo miran."""
    salt = secrets.token_bytes(16)
    return {"xk": sealbox.x25519_keypair(words_secret(ent, salt))[1].hex(), "xs": salt.hex()}


def _hex(value, size: int) -> bytes | None:
    try:
        out = bytes.fromhex(value) if isinstance(value, str) else b""
    except ValueError:
        return None
    return out if len(out) == size else None


def key_of(account) -> tuple[bytes, bytes] | None:
    """(llave pública, sal) de una cuenta; None si es de antes y aún no la tiene."""
    seed = account.get("seed") if isinstance(account, dict) else None
    if not isinstance(seed, dict):
        return None
    public, salt = _hex(seed.get("xk"), 32), _hex(seed.get("xs"), 16)
    return (public, salt) if public and salt else None


def keys(accts) -> tuple[dict, list]:
    """({cuenta: llave pública}, [cuentas en uso sin ella])."""
    have, without = {}, []
    for name, a in sorted(((accts or {}).get("accounts") or {}).items()):
        if not isinstance(a, dict) or a.get("status") not in GOOD:
            continue
        key = key_of(a)
        if key:
            have[name] = key[0]
        else:
            without.append(name)
    return have, without


def _aad(boot: str, name: str, account: str) -> bytes:
    return json.dumps([BOX_LABEL, boot, name, account], separators=(",", ":")).encode()


def seal(value: bytes, have: dict, boot: str, name: str) -> dict:
    """{cuenta: sobre} de un valor."""
    if len(value) != VALUE_LEN:
        raise ValueError("exit value")
    return {a: sealbox.seal_to(pub, value, _aad(boot, name, a)).hex() for a, pub in have.items()}


def gens(doc, boot: str | None, name: str) -> list[dict]:
    """Los sobres guardados para ese conjunto de este arranque, del más nuevo al más viejo."""
    if not isinstance(doc, dict) or not boot or doc.get("boot") != boot or doc.get("set") != name:
        return []
    got = doc.get("gens")
    return [g for g in got if isinstance(g, dict)][:GENS_MAX] if isinstance(got, list) else []


def document(boot: str, name: str, new: dict, before) -> dict:
    return {"v": 1, "boot": boot, "set": name, "gens": [new, *before][:GENS_MAX]}


def can(doc, boot: str | None, name: str) -> list[str]:
    """Las cuentas que tienen sobre para ese conjunto."""
    return sorted({str(a) for g in gens(doc, boot, name) for a in g})


def open_values(doc, boot: str | None, name: str, account: str, secret: bytes) -> list[bytes]:
    """Los valores que abre esa cuenta, del más nuevo al más viejo."""
    out = []
    for g in gens(doc, boot, name):
        try:
            value = sealbox.open_from(secret, bytes.fromhex(g.get(account) or ""), _aad(boot, name, account))
        except (ValueError, TypeError):
            continue
        if len(value) == VALUE_LEN and any(value) and value not in out:
            out.append(value)
    return out

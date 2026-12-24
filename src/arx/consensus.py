"""Arx · consensus — sobres firmados con Ed25519 y la llave propia de cada nodo.

Lo comparten el testigo (latidos), las vacunas (paquetes y delegaciones) y la red de Arx por pares (rc11: informes,
votos y peticiones; el jurado vive en `arx.jury`). El receptor verifica los bytes exactos ANTES de interpretar nada
de su contenido. El voto por organizaciones de pago que vivía aquí (y su servidor de recuento) lo sustituyó en rc11
el jurado sorteado de pares: un solo mecanismo de consenso (DevelopDocs/diseno-red-pares-rc11.md).
"""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone

from arx import ed25519

CLOCK_SKEW_S = 300


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _parse(s) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(s))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── sellar y abrir ───────────────────────────────────────────────────────────
def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "backslashreplace")


def seal(obj: dict, secret: bytes) -> dict:
    """El receptor verifica estos bytes exactos ANTES de interpretar nada de su contenido."""
    payload = canonical(obj)
    return {"payload": base64.b64encode(payload).decode(), "sig": ed25519.sign(secret, payload).hex()}


def unseal(sealed, public_hex: str) -> dict | None:
    """El contenido si la firma es de `public_hex`; si no, None y no se interpreta nada."""
    try:
        if isinstance(sealed, (bytes, str)):
            sealed = json.loads(sealed)
        payload = base64.b64decode(sealed["payload"], validate=True)
        signature = bytes.fromhex(sealed["sig"])
        public = bytes.fromhex(public_hex)
    except (ValueError, KeyError, TypeError):
        return None
    if not ed25519.verify(public, payload, signature):
        return None
    try:
        obj = json.loads(payload)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


# ── la llave del nodo ────────────────────────────────────────────────────────
def _key_path():
    from arx import config
    return config.state_dir() / "node.key"


def node_secret() -> bytes:
    """La llave del nodo: se crea una vez (0600) y nunca sale del host."""
    path = _key_path()
    try:
        with open(path, encoding="ascii", newline="\n") as f:
            return bytes.fromhex(f.read().strip())
    except FileNotFoundError:
        pass
    secret = os.urandom(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # otro hilo la creó a la vez: vale la suya
        return node_secret()
    with os.fdopen(fd, "w") as f:
        f.write(secret.hex() + "\n")
    return secret


def _gate_holds() -> bool:
    from arx.modules import gatesign
    return gatesign.held()


def node_public() -> str:
    """The node's public key (hex). 0.1.2 (gatesign): with the key in the gate, the one it gives (not read here)."""
    if _gate_holds():
        from arx.modules import gatesign
        return gatesign.pubs()[gatesign.NODE]
    return ed25519.public_key(node_secret()).hex()


def node_seal(obj: dict) -> dict:
    """`obj` sealed with the node key: here, or by the gate when it holds the key (gatesign.Unavailable if it does not
    sign it)."""
    if _gate_holds():
        from arx.modules import gatesign
        return gatesign.seal_node(obj)
    return seal(obj, node_secret())


def node_obs_salt(at: int) -> str:
    """The salt of a commitment of what this node sees (beaconstats.obs_salt), from the node key."""
    if _gate_holds():
        from arx.modules import gatesign
        return gatesign.obs_salt(at)
    from arx import beaconstats
    return beaconstats.obs_salt(node_secret(), at)

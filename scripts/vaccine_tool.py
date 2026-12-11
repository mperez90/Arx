#!/usr/bin/env python3
"""Herramienta de ASL para el canal de vacunas: crear la clave offline y firmar. Solo stdlib.

La clave privada NO va en el agente ni en este repositorio. Úsala en una máquina aparte y guárdala
sin conexión: quien la tenga puede repartir reglas a todos los Arx del mundo.

    python3 scripts/vaccine_tool.py genkey asl-vaccines.key    # crea la clave (0600) y dice la pública
    python3 scripts/vaccine_tool.py pubkey asl-vaccines.key    # la pública, para ASL_PUBKEY en vaccines.py
    python3 scripts/vaccine_tool.py sign feed.json asl-vaccines.key -o feed.signed.json

El productor de producción es `tools/vaccines/feed.py` (llave en el Llavero, delegaciones de los canales de los
señuelos y de la red, validación con la misma función que los hosts). Esto queda para firmar a mano un paquete del
canal revisado: siempre con `kind: feed` (desde rc11 cada Arx lo exige; la delegación «auto» del consenso antiguo ya
no existe: la sustituyó el jurado de pares).

La firma es la de `arx.ed25519` (cegada y con pasos fijos). Aun así, la clave maestra se usa en una
máquina offline: nadie mide tiempos donde no hay red.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import consensus, ed25519  # noqa: E402


public_key, sign = ed25519.public_key, ed25519.sign


def signed_feed(feed: dict, secret: bytes) -> dict:
    """El receptor verifica estos bytes exactos ANTES de interpretar nada de su contenido. Siempre `kind: feed`."""
    if feed.get("kind", "feed") != "feed":
        raise ValueError("a reviewed-channel package must have kind 'feed'")
    return consensus.seal({**feed, "kind": "feed"}, secret)


def _read_key(path: str) -> bytes:
    return bytes.fromhex(open(path, encoding="ascii").read().strip())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("genkey").add_argument("key")
    sub.add_parser("pubkey").add_argument("key")
    s = sub.add_parser("sign")
    s.add_argument("feed")
    s.add_argument("key")
    s.add_argument("-o", "--out", required=True)
    args = ap.parse_args()
    if args.cmd == "genkey":
        secret = secrets.token_bytes(32)
        fd = os.open(args.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # nunca pisa una clave
        with os.fdopen(fd, "w") as f:
            f.write(secret.hex() + "\n")
        print(f"Clave en {args.key}. Guárdala sin conexión.\nPública: {public_key(secret).hex()}")
    elif args.cmd == "pubkey":
        print(public_key(_read_key(args.key)).hex())
    else:
        with open(args.feed, encoding="utf-8") as f:
            feed = json.load(f)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(signed_feed(feed, _read_key(args.key)), f)
        print(f"Firmado: {args.out} (serial {feed.get('serial')}, {len(feed.get('vaccines', []))} vacunas)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

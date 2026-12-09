#!/usr/bin/env python3
"""Arx · el lado que PRODUCE las vacunas (D2, red de Arx). Lo usa ASL, nunca un host defendido.

Cada Arx ya sabe recibir: paquete firmado con Ed25519, serial creciente (repetir uno antiguo no deshace una
retirada), validación local que no ejecuta nada y despliegue escalonado (`arx vaccines`). Esto es lo que faltaba:

  keygen      la llave maestra (privada, 0600, para guardarla offline) y su pública para ASL_PUBKEY
  candidates  de los indicadores de un señuelo (`arx forensics --indicators`) a vacunas candidatas: IPs públicas
              de atacantes confirmados y hashes de lo que quedó en cuarentena, con caducidad corta
  build       valida cada vacuna con la MISMA función que usará cada host (`vaccines.validate`, sin muestras del
              host), sube el serial respecto al paquete anterior (verificado con la pública) y firma
  verify      abre un paquete con la pública y resume lo que lleva

La llave privada llega por la entrada estándar (de un llavero o de una tarjeta), nunca por argumento ni fichero
temporal. Lo que no valida no se firma: el productor se equivoca antes que los hosts.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))

from arx import consensus, ed25519  # noqa: E402

MAX_TTL_DAYS = 30
DEFAULT_TTL_DAYS = 7
_SOURCE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def keygen(out_dir: str) -> str:
    secret = os.urandom(32)
    path = os.path.join(out_dir, "asl-vaccines.key")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # nunca pisa una llave que ya existe
    with os.fdopen(fd, "w") as f:
        f.write(secret.hex() + "\n")
    return ed25519.public_key(secret).hex()


def candidates(indicators: list[dict], source: str, ttl_days: int = DEFAULT_TTL_DAYS,
               now: datetime | None = None) -> list[dict]:
    """Una vacuna por señuelo y día con lo que su Arx confirmó. Solo IPs globales únicas (/32, /128) y sha256."""
    from arx.modules import attack
    if not _SOURCE.match(source):
        raise ValueError("source")
    now = now or _now()
    ttl = max(1, min(int(ttl_days), MAX_TTL_DAYS))
    ips, hashes, kinds = set(), set(), set()
    for ind in indicators:
        if not isinstance(ind, dict) or ind.get("arx_indicators") != 1:
            raise ValueError("indicators")
        for raw in ind.get("ips") or []:
            addr = ipaddress.ip_address(str(raw))
            if addr.is_global:
                ips.add(str(addr))
        for h in ind.get("sha256") or []:
            if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h):
                hashes.add(h)
        kinds.update(k for k in ind.get("attack_kinds") or [] if isinstance(k, str) and re.fullmatch(r"[a-z_]{1,32}", k))
    if not ips and not hashes:
        return []
    techniques = sorted({t for k in kinds for t in attack.technique_ids(k)})
    # la versión, de la hora: rehacerla el mismo día con más indicadores la sube (los hosts saltan una versión que ya
    # tienen: revisión de código)
    return [{"id": f"decoy.{source}.{now:%Y%m%d}", "version": int(now.timestamp()),
             "description": f"Confirmed on the ASL decoy {source} on {now:%Y-%m-%d}: "
                            f"{len(ips)} attacking address(es), {len(hashes)} malicious file(s).",
             "attack": techniques, "iocs": {"ips": sorted(ips), "sha256": sorted(hashes)},
             "expires": _iso(now + timedelta(days=ttl)), "rollout": 100}]


def build(vaccines: list[dict], secret: bytes, previous: dict | None = None, pubkey: str | None = None,
          revoked: list[str] | None = None, now: datetime | None = None) -> dict:
    """El paquete firmado. ValueError si algo no valida o el anterior no es de esta llave."""
    from arx.modules import vaccines as vac
    now = now or _now()
    serial = 1
    if previous is not None:
        old = consensus.unseal(previous, pubkey or ed25519.public_key(secret).hex())
        if old is None or type(old.get("serial")) is not int:
            raise ValueError("previous feed: invalid signature or serial")
        serial = old["serial"] + 1
    ids = set()
    for v in vaccines:
        status, why = vac.validate(v, samples=[])
        if status != "valid":
            raise ValueError(f"{v.get('id') if isinstance(v, dict) else '?'}: {status} ({why})")
        if v["id"] in ids:
            raise ValueError(f"{v['id']}: duplicated")
        ids.add(v["id"])
    feed = {"kind": "feed", "serial": serial, "issued": _iso(now), "vaccines": vaccines,
            "revoked": sorted(set(revoked or []))}
    return consensus.seal(feed, secret)


def verify(sealed: dict, pubkey: str) -> dict | None:
    return consensus.unseal(sealed, pubkey)


def _read_secret() -> bytes:
    raw = sys.stdin.readline().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", raw):
        raise SystemExit("the private key (64 hex) is expected on standard input")
    return bytes.fromhex(raw)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="feed.py", description="Arx vaccine producer (ASL side)")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", required=True)
    c = sub.add_parser("candidates")
    c.add_argument("--from", dest="sources", action="append", required=True, help="arx forensics --indicators JSON")
    c.add_argument("--source", required=True, help="decoy name, e.g. htv-fs01")
    c.add_argument("--days", type=int, default=DEFAULT_TTL_DAYS)
    b = sub.add_parser("build")
    b.add_argument("--vaccines", required=True)
    b.add_argument("--previous")
    b.add_argument("--pubkey")
    b.add_argument("--revoke", action="append", default=[])
    b.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--pubkey", required=True)
    v.add_argument("feed")
    a = p.parse_args(argv)
    if a.cmd == "keygen":
        print(keygen(a.out))
        return 0
    if a.cmd == "candidates":
        inds = []
        for path in a.sources:
            with open(path, encoding="utf-8") as f:
                inds.append(json.load(f))
        print(json.dumps(candidates(inds, a.source, a.days), indent=1))
        return 0
    if a.cmd == "build":
        with open(a.vaccines, encoding="utf-8") as f:
            vs = json.load(f)
        prev = None
        if a.previous:
            with open(a.previous, encoding="utf-8") as f:
                prev = json.load(f)
        sealed = build(vs if isinstance(vs, list) else [vs], _read_secret(), prev, a.pubkey, a.revoke)
        tmp = a.out + ".part"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(sealed, f)
        os.replace(tmp, a.out)
        print(f"signed: {a.out}")
        return 0
    with open(a.feed, encoding="utf-8") as f:
        feed = verify(json.load(f), a.pubkey)
    if feed is None:
        print("INVALID signature")
        return 1
    print(json.dumps({"serial": feed.get("serial"), "issued": feed.get("issued"),
                      "vaccines": [(x.get("id"), len((x.get("iocs") or {}).get("ips") or []),
                                    len((x.get("iocs") or {}).get("sha256") or [])) for x in feed.get("vaccines") or []],
                      "revoked": feed.get("revoked")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
